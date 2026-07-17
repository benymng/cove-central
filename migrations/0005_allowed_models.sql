-- Org-level allowlist of models members may use. When NULL (the default), the
-- org is unrestricted and members can use any model the gateway serves — this
-- keeps every pre-migration database working unchanged. When set to an array of
-- model ids, members' clients only surface models whose id is in the list.
-- Admins edit this from the dashboard's Models tab; the existing org_update RLS
-- policy (admins only) already gates writes, and org_select lets members read it.
alter table public.organizations
  add column if not exists allowed_models text[];
