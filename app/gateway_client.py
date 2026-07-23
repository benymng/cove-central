"""Thin client for talking to a single company's cove_gateway.

cove-central calls a gateway's existing ADMIN_TOKEN-protected admin API to mint
and revoke user keys, and its metrics API to read usage. Each org's gateway URL
and admin token come from Supabase (see supabase_auth.get_org_gateway).
"""
from typing import Any, Dict, List, Optional

import httpx
from fastapi import HTTPException, status


def normalize_base(url: str) -> str:
    """Reduce any gateway URL to its scheme+host base.

    Accepts a bare base ("https://acme.example.com") or a full chat endpoint
    ("https://acme.example.com/v1/chat/completions") and returns the base.
    """
    base = (url or "").strip().rstrip("/")
    for suffix in ("/v1/chat/completions", "/chat/completions", "/v1"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base.rstrip("/")


def _admin_headers(token: str) -> Dict[str, str]:
    return {"X-Admin-Token": token, "Content-Type": "application/json"}


async def create_user(gateway_url: str, admin_token: str, name: str) -> Dict[str, str]:
    """Provision a gateway user + key. Returns {gateway_user_id, api_key}."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.post(
            f"{base}/api/admin/users", headers=_admin_headers(admin_token), json={"name": name}
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway provision failed ({resp.status_code}): {resp.text}",
        )
    data = resp.json()
    return {"gateway_user_id": data["user"]["id"], "api_key": data["api_key"]}


async def deactivate_user(gateway_url: str, admin_token: str, gateway_user_id: str) -> Dict[str, Any]:
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.post(
            f"{base}/api/admin/users/{gateway_user_id}/deactivate",
            headers=_admin_headers(admin_token),
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway deactivate failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def set_allowed_models(
    gateway_url: str, admin_token: str, models: Optional[List[str]]
) -> Dict[str, Any]:
    """Push the org's model allowlist to its gateway so it can enforce it
    server-side. Pass None to make the gateway unrestricted again."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.put(
            f"{base}/api/admin/allowed-models",
            headers=_admin_headers(admin_token),
            json={"models": models},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway allowlist update failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def get_custom_providers(gateway_url: str, admin_token: str) -> List[Dict[str, Any]]:
    """The org's registered custom providers, with api_keys redacted by the
    gateway (each carries a has_key boolean instead). For the admin editor."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(
            f"{base}/api/admin/custom-providers", headers=_admin_headers(admin_token)
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway provider read failed ({resp.status_code}): {resp.text}",
        )
    return resp.json().get("providers", [])


async def set_custom_providers(
    gateway_url: str, admin_token: str, providers: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Push the org's custom OpenAI-compatible providers to its gateway, keys and
    all — the key lives only on the gateway. A provider whose api_key is blank
    keeps whatever the gateway already has stored for that id."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.put(
            f"{base}/api/admin/custom-providers",
            headers=_admin_headers(admin_token),
            json={"providers": providers},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway provider update failed ({resp.status_code}): {resp.text}",
        )
    return resp.json().get("providers", [])


async def list_users(gateway_url: str, admin_token: str) -> List[Dict[str, Any]]:
    """Every key on the gateway with its token budgets and usage so far.

    A gateway serves exactly one business, so this is the whole org's key list.
    Never includes key material — the gateway only stores key hashes.
    """
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(f"{base}/api/admin/users", headers=_admin_headers(admin_token))
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway user list failed ({resp.status_code}): {resp.text}",
        )
    return resp.json().get("users", [])


async def set_user_limits(
    gateway_url: str, admin_token: str, gateway_user_id: str, limits: Dict[str, Any]
) -> Dict[str, Any]:
    """Set one key's budgets on the gateway. None values mean unlimited.

    `limits` carries the four provider-split budgets (local tokens, cloud USD,
    each daily/monthly); it's passed through as a unit so adding a budget doesn't
    mean re-threading a new parameter through every layer.
    """
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.put(
            f"{base}/api/admin/users/{gateway_user_id}/limits",
            headers=_admin_headers(admin_token),
            json=limits,
        )
    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="That key no longer exists on the gateway. Rotate the member's key and retry.",
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway limits update failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def get_model_prices(gateway_url: str, admin_token: str) -> Dict[str, Any]:
    """The gateway's per-model USD rates: defaults, admin overrides, effective."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(
            f"{base}/api/admin/model-prices", headers=_admin_headers(admin_token)
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway price fetch failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def set_model_prices(
    gateway_url: str, admin_token: str, prices: Dict[str, Dict[str, float]]
) -> Dict[str, Any]:
    """Replace the gateway's admin price overrides. {} falls back to defaults."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.put(
            f"{base}/api/admin/model-prices",
            headers=_admin_headers(admin_token),
            json={"prices": prices},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway price update failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def recent_metrics(
    gateway_url: str, admin_token: str, limit: int = 1000, since: Optional[str] = None
) -> List[Dict[str, Any]]:
    """All recent calls on the gateway. A gateway serves exactly one business, so
    this is the whole organization's usage.

    Needs the ADMIN_TOKEN: the gateway scopes an unauthenticated or member-key
    read to that member alone, so org-wide requires proving we're the control
    plane. The token stays server-side here, as with every other admin call.
    """
    base = normalize_base(gateway_url)
    params: Dict[str, Any] = {"limit": limit}
    if since:
        params["since"] = since
    async with httpx.AsyncClient(timeout=20) as client:
        # /api/usage/recent is the current path; the gateway keeps /api/metrics/recent
        # as an alias, but "metrics" in the URL is blocked by browser privacy filters.
        resp = await client.get(
            f"{base}/api/usage/recent",
            headers=_admin_headers(admin_token),
            params=params,
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway metrics failed ({resp.status_code}): {resp.text}",
        )
    return resp.json().get("metrics", [])


async def recent_audit(gateway_url: str, admin_token: str, limit: int = 200) -> List[Dict[str, Any]]:
    """The gateway's privileged-action audit trail (key create/revoke, allowlist
    changes, blocked-model attempts). Guarded by the gateway ADMIN_TOKEN."""
    base = normalize_base(gateway_url)
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(
            f"{base}/api/admin/audit-log",
            headers=_admin_headers(admin_token),
            params={"limit": limit},
        )
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gateway audit log failed ({resp.status_code}): {resp.text}",
        )
    return resp.json().get("entries", [])
