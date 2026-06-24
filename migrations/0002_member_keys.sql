-- Per-member OpenAI (cloud) key, set by the org admin from the dashboard. The
-- gateway key already lives on memberships.gateway_api_key; this adds the cloud
-- key each member uses for OpenAI passthrough. RLS on memberships already scopes
-- the whole row (member reads own; admins read/write their org), so the new
-- column needs no extra policy.
alter table public.memberships
  add column if not exists openai_api_key text;
