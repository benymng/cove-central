-- Org-level feature flag for image generation. When enabled, members with an
-- assigned OpenAI key can generate images (via the gateway's OpenAI proxy,
-- billed to their own key). Admins toggle this from the dashboard; the existing
-- org_update RLS policy (admins only) already gates writes, and org_select lets
-- members read it. Default ON: the admin already controls who gets an OpenAI
-- key, so a separate opt-in would be redundant friction.
alter table public.organizations
  add column if not exists image_gen_enabled boolean not null default true;
