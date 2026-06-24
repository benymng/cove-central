-- Per-org gateway registration for the multi-tenant control plane.
--
-- Each business runs its own single-business cove_gateway. cove-central needs to
-- know, per org:
--   * the gateway base URL  -> stored on organizations.gateway_url. Members read
--     this (via the existing org_select RLS policy) to know which gateway to
--     chat with.
--   * the gateway ADMIN_TOKEN -> stored in org_gateways, which is CENTRAL-ONLY
--     (no client RLS policies); only the service role / cove-central can read it.

alter table public.organizations
  add column if not exists gateway_url text;

create table if not exists public.org_gateways (
  organization_id      uuid primary key references public.organizations (id) on delete cascade,
  gateway_admin_token  text not null,
  updated_at           timestamptz not null default now()
);

-- RLS on, no policies: only the service role (cove-central) may read/write the
-- admin token. Clients never see it.
alter table public.org_gateways enable row level security;
