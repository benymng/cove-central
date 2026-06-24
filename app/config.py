import os

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """cove-central configuration.

    cove-central is the single, shared control plane for all businesses. It owns
    Supabase identity/org authorization and routes per-org key provisioning and
    metrics to each company's own cove_gateway deployment.
    """

    # Supabase (the shared identity & organization store).
    #   SUPABASE_URL              e.g. https://<ref>.supabase.co
    #   SUPABASE_SERVICE_ROLE_KEY service-role key for trusted reads/writes of
    #                             memberships + org gateway config (bypasses RLS).
    #   SUPABASE_JWT_SECRET       optional: only needed to verify legacy HS256
    #                             access tokens. New projects sign with asymmetric
    #                             keys verified via the project's JWKS (derived
    #                             from SUPABASE_URL), so this can be left empty.
    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "")
    SUPABASE_SERVICE_ROLE_KEY: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
    SUPABASE_JWT_SECRET: str = os.getenv("SUPABASE_JWT_SECRET", "")

    # CORS allow-list for the desktop client. "*" is fine for a Tauri app.
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "*")


settings = Settings()
