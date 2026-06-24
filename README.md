# cove-central

The universal control plane for Cove. One shared FastAPI service that handles
**auth and everything common across all businesses**, while each company runs
its own single-business [`cove_gateway`](../cove_gateway) for inference + metering.

## Responsibilities

- Verify Supabase identity (access-token JWTs — ES256/RS256 via JWKS, or legacy
  HS256) and authorize **org admins**.
- Hold the **shared identity/org schema** in Supabase (organizations, profiles,
  memberships, access codes) — see `migrations/`.
- Per-org **gateway registration**: an admin stores their company's gateway URL +
  admin token (the token is kept central-only, never sent to clients).
- **Provision / revoke** per-member gateway keys by calling that org's gateway
  admin API.
- Aggregate per-org **usage metrics** from that org's gateway.

```
desktop client ──auth/org ops──▶ cove-central ──admin API──▶ company gateway
       │                              │ (Supabase service role)
       └───────────── chat ───────────────────────────────▶ company gateway /v1
```

## Endpoints (`/api/org/*`, all require an admin Supabase JWT)

| Method | Path | Purpose |
| --- | --- | --- |
| `PUT`  | `/api/org/gateway` | Register/update this org's gateway URL + admin token |
| `GET`  | `/api/org/gateway` | Show configured gateway URL (never the token) |
| `POST` | `/api/org/provision-key` | Mint a gateway user + key for a member |
| `POST` | `/api/org/deactivate-key` | Revoke a member's gateway key |
| `GET`  | `/api/org/metrics` | Org-wide usage (read from the org's gateway) |

## Run

```
cp .env.example .env   # fill SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY
docker compose up -d --build      # serves on :8001
# or locally:
pip install -r requirements.txt && (cd app && uvicorn main:app --reload --port 8001)
```

## Supabase schema

Run the files in `migrations/` against the shared Supabase project (SQL editor),
in order: `0001` (identity/orgs), `0002` (member OpenAI key), `0003` (per-org
gateway registration). This is the canonical home for the identity schema; the
desktop client just consumes it.

## Config

| Var | Required | Notes |
| --- | --- | --- |
| `SUPABASE_URL` | yes | `https://<ref>.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | yes | service-role key (**secret**) |
| `SUPABASE_JWT_SECRET` | no | only for legacy HS256 tokens |
| `CORS_ORIGINS` | no | comma-separated; defaults to `*` |
