"""cove-central — the universal control plane for all Cove businesses.

Responsibilities:
  * verify Supabase identity (auth) and authorize org admins,
  * provision/revoke per-member gateway keys on each company's own cove_gateway,
  * aggregate per-org usage for the admin dashboard.

Each company runs its own single-business cove_gateway (inference + metering).
cove-central is shared across all of them.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from routers import account, org

app = FastAPI(
    title="cove-central",
    description="Universal control plane: auth + organization management for Cove.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",")] if settings.CORS_ORIGINS else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(org.router, prefix="/api")
app.include_router(account.router, prefix="/api")


@app.get("/")
def read_root():
    return {
        "name": "cove-central",
        "endpoints": {
            "health": "/health",
            "docs": "/docs",
            "set_gateway": "PUT /api/org/gateway",
            "get_gateway": "GET /api/org/gateway",
            "provision_key": "POST /api/org/provision-key",
            "deactivate_key": "POST /api/org/deactivate-key",
            "org_usage": "GET /api/org/usage",
            "org_usage (legacy alias)": "GET /api/org/metrics",
            "deactivate_my_keys": "POST /api/account/deactivate-my-keys",
        },
    }


@app.get("/health")
def health():
    configured = bool(settings.SUPABASE_URL and settings.SUPABASE_SERVICE_ROLE_KEY)
    return {"status": "healthy", "supabase_configured": configured}
