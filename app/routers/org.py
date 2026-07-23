"""Organization control-plane endpoints, called by the desktop admin dashboard.

Every endpoint authenticates the caller via their Supabase access token and
authorizes them as an active admin of an organization. Provisioning and metrics
are routed to that org's own cove_gateway.
"""
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

import gateway_client
import supabase_auth

router = APIRouter(prefix="/org", tags=["Organization"])


class SetGatewayRequest(BaseModel):
    gateway_url: str = Field(..., min_length=1, description="The org's gateway base URL")
    gateway_admin_token: str = Field(..., min_length=1, description="That gateway's ADMIN_TOKEN")


class ProvisionKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, description="Display name (e.g. the member's email)")


class DeactivateKeyRequest(BaseModel):
    gateway_user_id: str = Field(..., min_length=1)


class AllowedModelsRequest(BaseModel):
    # None => unrestricted; a list => the allowlist. Absent field also means None.
    models: Optional[List[str]] = Field(default=None)


class MemberLimitsRequest(BaseModel):
    """Budgets are split by provider: local inference burns our own hardware and
    is capped in tokens, cloud burns money and is capped in USD.

    None => unlimited for that period. The dashboard always sends all four, so
    this stays a plain "replace this key's budgets" write.
    """
    gateway_user_id: str = Field(..., min_length=1)
    daily_local_token_limit: Optional[int] = Field(default=None, ge=1)
    monthly_local_token_limit: Optional[int] = Field(default=None, ge=1)
    daily_cloud_usd_limit: Optional[float] = Field(default=None, gt=0)
    monthly_cloud_usd_limit: Optional[float] = Field(default=None, gt=0)


class ModelPricesRequest(BaseModel):
    # {model_id: {"input": usd_per_1m, "output": usd_per_1m}}
    prices: Dict[str, Dict[str, float]] = Field(default_factory=dict)


class CustomProvider(BaseModel):
    id: str = Field(..., min_length=1, description="Routing slug (X-Cove-Provider)")
    label: str = Field(..., min_length=1, description="Human-facing name")
    base_url: str = Field(..., min_length=1, description="OpenAI-compatible base URL")
    # Blank => keep the key already stored on the gateway for this id.
    api_key: Optional[str] = Field(default=None, description="Upstream API key")


class CustomProvidersRequest(BaseModel):
    providers: List[CustomProvider] = Field(default_factory=list)


async def _admin_gateway(request: Request):
    """Authorize the caller as an org admin and load their gateway config.

    Returns (organization_id, {"gateway_url", "gateway_admin_token"}). Raises 409
    if the admin hasn't registered their gateway yet.
    """
    ctx = await supabase_auth.require_org_admin(request)
    gw = await supabase_auth.get_org_gateway(ctx["organization_id"])
    if not gw:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No gateway configured for this organization. Set it first via PUT /api/org/gateway.",
        )
    return ctx["organization_id"], gw


@router.put("/gateway")
async def set_gateway(req: SetGatewayRequest, request: Request):
    """Register/update this org's gateway URL + admin token (admin-only)."""
    ctx = await supabase_auth.require_org_admin(request)
    base = gateway_client.normalize_base(req.gateway_url)
    await supabase_auth.set_org_gateway(ctx["organization_id"], base, req.gateway_admin_token)
    return {"status": "saved", "gateway_url": base}


@router.get("/gateway")
async def get_gateway(request: Request):
    """Return the configured gateway URL (never the token) + whether it's set."""
    ctx = await supabase_auth.require_org_admin(request)
    gw = await supabase_auth.get_org_gateway(ctx["organization_id"])
    return {"configured": gw is not None, "gateway_url": gw["gateway_url"] if gw else None}


@router.post("/provision-key")
async def provision_key(req: ProvisionKeyRequest, request: Request):
    """Mint a gateway user + API key for a member of the caller's org."""
    _, gw = await _admin_gateway(request)
    return await gateway_client.create_user(gw["gateway_url"], gw["gateway_admin_token"], req.name)


@router.post("/deactivate-key")
async def deactivate_key(req: DeactivateKeyRequest, request: Request):
    """Revoke a member's gateway key."""
    _, gw = await _admin_gateway(request)
    result = await gateway_client.deactivate_user(
        gw["gateway_url"], gw["gateway_admin_token"], req.gateway_user_id
    )
    return {"status": result.get("status", "ok"), "gateway_user_id": req.gateway_user_id}


@router.put("/allowed-models")
async def set_allowed_models(req: AllowedModelsRequest, request: Request):
    """Set the org's model allowlist (admin-only).

    Writes it to Supabase (so members' clients filter their pickers) AND pushes
    it to the org's gateway (so it's enforced server-side). Both must succeed;
    the gateway push happens second so a Supabase failure doesn't leave the
    gateway ahead of the source of truth.
    """
    org_id, gw = await _admin_gateway(request)
    await supabase_auth.set_org_allowed_models(org_id, req.models)
    await gateway_client.set_allowed_models(gw["gateway_url"], gw["gateway_admin_token"], req.models)
    return {"status": "saved", "models": req.models}


@router.get("/custom-providers")
async def get_custom_providers(request: Request):
    """The org's registered custom OpenAI-compatible providers (admin-only).

    Read straight from the gateway (the source of truth), with api_keys redacted
    to a has_key boolean — the dashboard needs base_url + whether a key is set,
    never the key itself."""
    _, gw = await _admin_gateway(request)
    providers = await gateway_client.get_custom_providers(
        gw["gateway_url"], gw["gateway_admin_token"]
    )
    return {"providers": providers}


@router.put("/custom-providers")
async def set_custom_providers(req: CustomProvidersRequest, request: Request):
    """Replace the org's custom providers (admin-only).

    Pushes the full records (base_url + api_key) to the org's gateway, then
    writes a redacted {id,label} mirror to Supabase so members' clients can list
    them. The gateway push happens first so the key reaches the enforcing tier
    before the member-visible mirror is published."""
    org_id, gw = await _admin_gateway(request)
    payload = [p.model_dump() for p in req.providers]
    saved = await gateway_client.set_custom_providers(
        gw["gateway_url"], gw["gateway_admin_token"], payload
    )
    await supabase_auth.set_org_custom_providers(org_id, saved)
    return {"status": "saved", "providers": saved}


@router.get("/member-keys")
async def member_keys(request: Request):
    """Every key on the org's gateway with its token budgets and usage so far.

    Proxied with the gateway ADMIN_TOKEN, which stays server-side here and is
    never exposed to the client — same trust model as key provisioning. The
    gateway only stores key hashes, so no key material can come back through.
    """
    org_id, gw = await _admin_gateway(request)
    users = await gateway_client.list_users(gw["gateway_url"], gw["gateway_admin_token"])
    return {"organization_id": org_id, "users": users}


@router.put("/member-limits")
async def set_member_limits(req: MemberLimitsRequest, request: Request):
    """Set one member key's token budgets (admin-only).

    Unlike the model allowlist this is gateway-only state: budgets are per-key,
    not per-org, and the gateway is the only thing that can enforce them, so
    there's no Supabase column to keep in sync.

    The caller can name any gateway_user_id, but _admin_gateway resolves the
    gateway from *their own* org — and one gateway serves exactly one business —
    so an admin can only ever reach their own org's keys.
    """
    _, gw = await _admin_gateway(request)
    limits = req.model_dump(exclude={"gateway_user_id"})
    return await gateway_client.set_user_limits(
        gw["gateway_url"], gw["gateway_admin_token"], req.gateway_user_id, limits
    )


@router.get("/model-prices")
async def model_prices(request: Request):
    """The gateway's per-model USD rates used to price cloud calls (admin-only)."""
    _, gw = await _admin_gateway(request)
    return await gateway_client.get_model_prices(gw["gateway_url"], gw["gateway_admin_token"])


@router.put("/model-prices")
async def update_model_prices(req: ModelPricesRequest, request: Request):
    """Override the gateway's per-model rates. Send {} to fall back to defaults.

    Gateway-only state, like budgets: the rates exist to price calls at the point
    they're metered, so the gateway is the only place they need to be.
    """
    _, gw = await _admin_gateway(request)
    return await gateway_client.set_model_prices(
        gw["gateway_url"], gw["gateway_admin_token"], req.prices
    )


# Canonical path is /api/org/usage; /api/org/metrics is kept as an alias because
# the desktop app shipped calling it. "metrics" in a URL trips browser privacy
# filters (the request dies as ERR_BLOCKED_BY_CLIENT before it leaves the page),
# so the web build calls /usage while older native clients keep hitting /metrics.
@router.get("/usage")
@router.get("/metrics")
async def org_metrics(
    request: Request,
    limit: int = Query(1000, ge=1, le=5000),
    since: Optional[str] = Query(None, description="ISO-8601 UTC lower bound; omit for all time."),
):
    """Org-wide usage, read from the org's gateway (one gateway == one org)."""
    org_id, gw = await _admin_gateway(request)
    metrics = await gateway_client.recent_metrics(
        gw["gateway_url"], gw["gateway_admin_token"], limit, since
    )
    return {"organization_id": org_id, "metrics": metrics}


@router.get("/audit-log")
async def org_audit_log(request: Request, limit: int = Query(200, ge=1, le=1000)):
    """The org gateway's privileged-action audit trail (admin-only).

    Proxied with the gateway ADMIN_TOKEN, which stays server-side in central and
    is never exposed to the client — same trust model as key provisioning.
    """
    org_id, gw = await _admin_gateway(request)
    entries = await gateway_client.recent_audit(gw["gateway_url"], gw["gateway_admin_token"], limit)
    return {"organization_id": org_id, "entries": entries}
