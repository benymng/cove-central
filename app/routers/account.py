"""Self-service account endpoints, called by a member for their *own* account.

Unlike routers/org.py (admin-only), these authorize the caller only as
themselves via their Supabase access token and act solely on their own rows.
"""
from typing import Any, Dict, List

from fastapi import APIRouter, Request

import gateway_client
import supabase_auth

router = APIRouter(prefix="/account", tags=["Account"])


@router.post("/deactivate-my-keys")
async def deactivate_my_keys(request: Request) -> Dict[str, Any]:
    """Revoke the caller's own gateway key(s) across every org they belong to.

    Called by the client right before it deletes the account (delete_my_account),
    while the Supabase JWT is still valid. The admin-only /org/deactivate-key path
    can't be used here because a member deleting their own account is not an admin.

    Best-effort by design: it reports which keys were revoked and which failed but
    never raises, so a gateway that's down can't block the user from deleting
    their account (App Store Guideline 5.1.1(v) requires deletion to succeed).
    """
    caller = supabase_auth.verify_token(request)
    memberships = await supabase_auth.get_user_memberships(caller.user_id)

    deactivated = 0
    failed: List[Dict[str, str]] = []
    for m in memberships:
        gw_user_id = m.get("gateway_user_id")
        org_id = m.get("organization_id")
        if not gw_user_id or not org_id:
            continue
        try:
            gw = await supabase_auth.get_org_gateway(org_id)
            if not gw:
                # No gateway configured for this org — nothing to revoke.
                continue
            await gateway_client.deactivate_user(
                gw["gateway_url"], gw["gateway_admin_token"], gw_user_id
            )
            deactivated += 1
        except Exception as exc:  # noqa: BLE001 — must not block account deletion
            failed.append({"organization_id": org_id, "error": str(exc)})

    return {"deactivated": deactivated, "failed": failed}
