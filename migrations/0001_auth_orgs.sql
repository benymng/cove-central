-- Cove auth & organizations schema.
--
-- Two-plane design: this Supabase database is the IDENTITY & ORGANIZATION plane.
-- It owns who can log in (Supabase Auth + Google), which organization they
-- belong to, their role, and the gateway API key assigned to them. The Cove
-- gateway remains the inference/metering plane and stores only key *hashes*.
--
-- Run this in the Supabase SQL editor. Safe to re-run (idempotent-ish: uses
-- "if not exists" / "create or replace"). See SETUP.md.

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table if not exists public.organizations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  created_by  uuid references auth.users (id) on delete set null,
  created_at  timestamptz not null default now()
);

-- One row per authenticated user, mirrored from auth.users by a trigger.
create table if not exists public.profiles (
  id          uuid primary key references auth.users (id) on delete cascade,
  email       text,
  full_name   text,
  avatar_url  text,
  created_at  timestamptz not null default now()
);

-- A user's place in an organization. Created by an admin (invite by email) with
-- user_id null/status 'invited'; linked to a real user + flipped to 'active' on
-- that user's first login. Holds the member's assigned gateway key.
create table if not exists public.memberships (
  id               uuid primary key default gen_random_uuid(),
  organization_id  uuid not null references public.organizations (id) on delete cascade,
  user_id          uuid references auth.users (id) on delete set null,
  email            text not null,
  role             text not null default 'member' check (role in ('admin', 'member')),
  status           text not null default 'invited' check (status in ('invited', 'active')),
  -- The member's gateway user id + raw cove_sk_ key (the gateway keeps only the
  -- hash). RLS restricts the key to the member themselves and their org admins.
  gateway_user_id  text,
  gateway_api_key  text,
  created_at       timestamptz not null default now(),
  unique (organization_id, email)
);

create index if not exists idx_memberships_email on public.memberships (lower(email));
create index if not exists idx_memberships_user on public.memberships (user_id);
create index if not exists idx_memberships_org on public.memberships (organization_id);

-- Single-use codes that gate becoming an admin (creating an organization).
create table if not exists public.access_codes (
  code        text primary key,
  used_by     uuid references auth.users (id) on delete set null,
  used_at     timestamptz,
  created_at  timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Helper functions (SECURITY DEFINER so they bypass RLS and the policies that
-- call them never recurse back into the same table's RLS).
-- ---------------------------------------------------------------------------

create or replace function public.is_org_admin(org uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.memberships
    where organization_id = org
      and user_id = auth.uid()
      and role = 'admin'
      and status = 'active'
  );
$$;

create or replace function public.is_org_member(org uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.memberships
    where organization_id = org
      and user_id = auth.uid()
  );
$$;

-- True if the caller is an admin of some org that `target` is also a member of.
-- Lets admins read their members' profile rows.
create or replace function public.can_admin_see_user(target uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.memberships m_target
    join public.memberships m_admin
      on m_admin.organization_id = m_target.organization_id
    where m_target.user_id = target
      and m_admin.user_id = auth.uid()
      and m_admin.role = 'admin'
      and m_admin.status = 'active'
  );
$$;

-- ---------------------------------------------------------------------------
-- New-user trigger: mirror auth.users -> profiles and auto-link any pending
-- invitations that were created for this email before the user existed.
-- ---------------------------------------------------------------------------

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, full_name, avatar_url)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name'),
    new.raw_user_meta_data ->> 'avatar_url'
  )
  on conflict (id) do update
    set email = excluded.email,
        full_name = coalesce(excluded.full_name, public.profiles.full_name),
        avatar_url = coalesce(excluded.avatar_url, public.profiles.avatar_url);

  update public.memberships
     set user_id = new.id,
         status  = case when status = 'invited' then 'active' else status end
   where user_id is null
     and lower(email) = lower(new.email);

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------------------------------------------------------------------------
-- RPCs called by the client.
-- ---------------------------------------------------------------------------

-- Called on every login: claim any invitation rows matching the caller's email
-- that were created after the account already existed.
create or replace function public.link_my_memberships()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    return;
  end if;
  update public.memberships
     set user_id = auth.uid(),
         status  = case when status = 'invited' then 'active' else status end
   where user_id is null
     and lower(email) = lower(auth.email());
end;
$$;

-- Onboarding for a brand-new admin: validate + consume a single-use access code,
-- create the organization, and make the caller its active admin -- atomically.
create or replace function public.redeem_access_code_and_create_org(p_name text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_code           public.access_codes%rowtype;
  v_org_id         uuid;
  v_membership_id  uuid;
begin
  if auth.uid() is null then
    raise exception 'Not authenticated';
  end if;

  select * into v_code from public.access_codes where code = p_code for update;
  if not found then
    raise exception 'Invalid access code' using errcode = 'P0001';
  end if;
  if v_code.used_by is not null then
    raise exception 'Access code already used' using errcode = 'P0001';
  end if;

  update public.access_codes
     set used_by = auth.uid(), used_at = now()
   where code = p_code;

  insert into public.organizations (name, created_by)
  values (coalesce(nullif(btrim(p_name), ''), 'My Organization'), auth.uid())
  returning id into v_org_id;

  insert into public.memberships (organization_id, user_id, email, role, status)
  values (v_org_id, auth.uid(), auth.email(), 'admin', 'active')
  returning id into v_membership_id;

  return jsonb_build_object('organization_id', v_org_id, 'membership_id', v_membership_id);
end;
$$;

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------

alter table public.organizations enable row level security;
alter table public.profiles      enable row level security;
alter table public.memberships   enable row level security;
alter table public.access_codes  enable row level security;
-- access_codes intentionally gets NO policies: only the SECURITY DEFINER RPC
-- above (and service_role) may touch it.

-- organizations -------------------------------------------------------------
drop policy if exists org_select on public.organizations;
create policy org_select on public.organizations
  for select using (public.is_org_member(id));

drop policy if exists org_update on public.organizations;
create policy org_update on public.organizations
  for update using (public.is_org_admin(id)) with check (public.is_org_admin(id));

-- profiles ------------------------------------------------------------------
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles
  for select using (id = auth.uid() or public.can_admin_see_user(id));

drop policy if exists profiles_update on public.profiles;
create policy profiles_update on public.profiles
  for update using (id = auth.uid()) with check (id = auth.uid());

-- memberships ---------------------------------------------------------------
drop policy if exists memberships_select on public.memberships;
create policy memberships_select on public.memberships
  for select using (
    user_id = auth.uid()
    or lower(email) = lower(coalesce(auth.email(), ''))
    or public.is_org_admin(organization_id)
  );

drop policy if exists memberships_insert on public.memberships;
create policy memberships_insert on public.memberships
  for insert with check (public.is_org_admin(organization_id));

drop policy if exists memberships_update on public.memberships;
create policy memberships_update on public.memberships
  for update using (public.is_org_admin(organization_id))
  with check (public.is_org_admin(organization_id));

drop policy if exists memberships_delete on public.memberships;
create policy memberships_delete on public.memberships
  for delete using (public.is_org_admin(organization_id));

-- ---------------------------------------------------------------------------
-- Grants. RLS still gates individual rows; service_role (gateway) bypasses RLS.
-- ---------------------------------------------------------------------------

grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.organizations to authenticated;
grant select, insert, update, delete on public.memberships   to authenticated;
grant select, update                 on public.profiles       to authenticated;

grant execute on function public.redeem_access_code_and_create_org(text, text) to authenticated;
grant execute on function public.link_my_memberships()                          to authenticated;
grant execute on function public.is_org_admin(uuid)                             to authenticated;
grant execute on function public.is_org_member(uuid)                            to authenticated;
grant execute on function public.can_admin_see_user(uuid)                       to authenticated;

-- ---------------------------------------------------------------------------
-- Seed: one access code for the first admin. CHANGE THIS before going live and
-- add more as needed:  insert into public.access_codes (code) values ('...');
-- ---------------------------------------------------------------------------
insert into public.access_codes (code)
values ('COVE-ADMIN-0001')
on conflict (code) do nothing;
