"""Supabase auth + authorization for cove-central.

Admins call cove-central with their Supabase *access token* (a JWT) as
`Authorization: Bearer <jwt>`. We:
  1. verify the JWT locally (asymmetric ES256/RS256 via the project's JWKS, or
     legacy HS256 with the shared secret), and
  2. authorize the caller by reading their membership/role and their org's
     gateway config straight from Supabase with the service-role key (bypasses
     RLS), so the client can never spoof which organization it manages.
"""
from functools import lru_cache
from typing import Any, Dict, List, Optional

import httpx
import jwt
from fastapi import HTTPException, Request, status

from config import settings


class Caller:
    """An authenticated Supabase user resolved from a verified access token."""

    def __init__(self, user_id: str, email: Optional[str]):
        self.user_id = user_id
        self.email = email


def _require_configured() -> None:
    if not (settings.SUPABASE_URL and settings.SUPABASE_SERVICE_ROLE_KEY):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="cove-central is not configured (set SUPABASE_URL and "
            "SUPABASE_SERVICE_ROLE_KEY).",
        )


def _bearer(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    parts = auth.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
        return parts[1].strip()
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing Supabase access token.",
    )


# Supabase signs access tokens with per-project asymmetric keys (ES256, and
# sometimes RS256), exposed as a JWKS. Older projects use a symmetric HS256
# secret. We support both. The JWKS client caches keys internally.
@lru_cache(maxsize=1)
def _jwks_client() -> "jwt.PyJWKClient":
    url = f"{settings.SUPABASE_URL.rstrip('/')}/auth/v1/.well-known/jwks.json"
    return jwt.PyJWKClient(url)


def verify_token(request: Request) -> Caller:
    """Verify the request's Supabase JWT and return the calling user."""
    _require_configured()
    token = _bearer(request)
    opts = {"require": ["sub", "exp"]}
    try:
        alg = jwt.get_unverified_header(token).get("alg", "")
        if alg == "HS256":
            if not settings.SUPABASE_JWT_SECRET:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="HS256 token but SUPABASE_JWT_SECRET is not configured.",
                )
            claims = jwt.decode(
                token,
                settings.SUPABASE_JWT_SECRET,
                algorithms=["HS256"],
                audience="authenticated",
                options=opts,
            )
        else:
            signing_key = _jwks_client().get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["ES256", "RS256"],
                audience="authenticated",
                options=opts,
            )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired.")
    except jwt.PyJWKClientError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Key lookup failed: {exc}")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid token: {exc}")

    sub = claims.get("sub")
    if not sub:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token missing subject.")
    return Caller(user_id=sub, email=claims.get("email"))


# --------------------------------------------------------------------------
# Supabase REST (PostgREST) helpers, called with the service-role key.
# --------------------------------------------------------------------------

def _rest_url(path: str) -> str:
    return f"{settings.SUPABASE_URL.rstrip('/')}/rest/v1/{path}"


def _service_headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = {
        "apikey": settings.SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {settings.SUPABASE_SERVICE_ROLE_KEY}",
        "Accept": "application/json",
    }
    if extra:
        headers.update(extra)
    return headers


async def _rest_get(path: str, params: Dict[str, str]) -> Any:
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(_rest_url(path), headers=_service_headers(), params=params)
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Supabase lookup failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def require_org_admin(request: Request) -> Dict[str, Any]:
    """Verify the caller and confirm they are an active admin of an org.

    Returns {"caller": Caller, "organization_id": str}. Raises 403 otherwise.
    """
    caller = verify_token(request)
    rows = await _rest_get(
        "memberships",
        {
            "select": "organization_id,role,status",
            "user_id": f"eq.{caller.user_id}",
            "role": "eq.admin",
            "status": "eq.active",
            "limit": "1",
        },
    )
    if not rows:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not an active admin of any organization.",
        )
    return {"caller": caller, "organization_id": rows[0]["organization_id"]}


async def get_user_memberships(user_id: str) -> List[Dict[str, Any]]:
    """Return the caller's own membership rows (org id + gateway user id).

    Used by self-service account closure to revoke the member's gateway key(s)
    before their Supabase user is deleted. Read with the service-role key so it
    works regardless of the caller's role — it only ever returns their own rows.
    """
    return await _rest_get(
        "memberships",
        {
            "select": "organization_id,gateway_user_id",
            "user_id": f"eq.{user_id}",
        },
    )


async def get_org_gateway(organization_id: str) -> Optional[Dict[str, str]]:
    """Return {"gateway_url", "gateway_admin_token"} for an org, or None if the
    admin hasn't configured their gateway yet."""
    url_rows = await _rest_get(
        "organizations",
        {"select": "gateway_url", "id": f"eq.{organization_id}", "limit": "1"},
    )
    gw_rows = await _rest_get(
        "org_gateways",
        {"select": "gateway_admin_token", "organization_id": f"eq.{organization_id}", "limit": "1"},
    )
    gateway_url = (url_rows[0].get("gateway_url") if url_rows else None) or None
    token = (gw_rows[0].get("gateway_admin_token") if gw_rows else None) or None
    if not gateway_url or not token:
        return None
    return {"gateway_url": gateway_url, "gateway_admin_token": token}


async def set_org_allowed_models(organization_id: str, models: Optional[List[str]]) -> None:
    """Persist the org's model allowlist on the organizations row (members read
    it via RLS to filter their pickers). None clears the restriction."""
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.patch(
            _rest_url("organizations"),
            headers=_service_headers({"Content-Type": "application/json", "Prefer": "return=minimal"}),
            params={"id": f"eq.{organization_id}"},
            json={"allowed_models": models},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to save allowlist ({resp.status_code}): {resp.text}",
        )


async def set_org_custom_providers(
    organization_id: str, providers: List[Dict[str, Any]]
) -> None:
    """Persist a REDACTED mirror of the org's custom providers on the
    organizations row so members' clients can list them in the model picker.

    Only public metadata ({id, label}) is stored here — never base_url or
    api_key. The full record with the key lives on the gateway; members route to
    these providers through the gateway and must never see the credential."""
    mirror = [
        {"id": p.get("id"), "label": p.get("label")}
        for p in providers
        if p.get("id")
    ]
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.patch(
            _rest_url("organizations"),
            headers=_service_headers({"Content-Type": "application/json", "Prefer": "return=minimal"}),
            params={"id": f"eq.{organization_id}"},
            json={"custom_providers": mirror},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to save custom providers ({resp.status_code}): {resp.text}",
        )


async def set_org_gateway(organization_id: str, gateway_url: str, gateway_admin_token: str) -> None:
    """Persist an org's gateway base URL (on organizations, member-readable) and
    its admin token (on org_gateways, central-only)."""
    async with httpx.AsyncClient(timeout=15) as client:
        # Public-ish base URL lives on organizations so members can chat to it.
        r1 = await client.patch(
            _rest_url("organizations"),
            headers=_service_headers({"Content-Type": "application/json", "Prefer": "return=minimal"}),
            params={"id": f"eq.{organization_id}"},
            json={"gateway_url": gateway_url},
        )
        # Secret admin token is upserted into the central-only table.
        r2 = await client.post(
            _rest_url("org_gateways"),
            headers=_service_headers(
                {"Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal"}
            ),
            json={"organization_id": organization_id, "gateway_admin_token": gateway_admin_token},
        )
    for r in (r1, r2):
        if r.status_code >= 400:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to save gateway config ({r.status_code}): {r.text}",
            )
