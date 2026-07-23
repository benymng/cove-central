-- Custom OpenAI-compatible providers the org's admin has registered (DeepSeek,
-- Kimi, Together, a self-hosted vLLM, …). This column holds ONLY a redacted,
-- member-readable mirror — a JSON array of {id, label} — so members' clients can
-- list these providers in the model picker.
--
-- The full record (base_url + api_key) lives on the org's gateway, never in
-- Supabase: members reach these providers through the gateway with their Cove
-- key and must never see the upstream credential. cove-central writes this
-- mirror whenever an admin edits providers in the dashboard (see
-- routers/org.py PUT /api/org/custom-providers).
--
-- NULL / empty (the default) means the org has no custom providers, which keeps
-- every pre-migration database working unchanged. The existing org_update RLS
-- policy (admins only) already gates writes and org_select lets members read it.
alter table public.organizations
  add column if not exists custom_providers jsonb;
