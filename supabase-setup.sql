-- =====================================================================
--  Hotel Accounts: database setup for Supabase
--  How to use: Supabase dashboard > SQL Editor > New query >
--  paste this whole file > Run.  Safe to run once on a new project.
--
--  Who can see what (enforced by the database itself):
--   * The FIRST person to sign up becomes the admin (you).
--   * Everyone after that starts as "pending" and sees nothing until
--     the admin approves them as a sales rep.
--   * Sales reps see only the hotels assigned to them, plus those
--     hotels' invoices, payments, history and email requests.
--   * Only the admin can record payments, set commission rates,
--     reassign hotels, delete things, and approve emails.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- People ----------
create table public.profiles (
  id              uuid primary key references auth.users(id) on delete cascade,
  email           text,
  name            text not null default '',
  phone           text not null default '',
  role            text not null default 'pending'
                  check (role in ('pending','rep','admin','disabled')),
  commission_rate numeric not null default 0,      -- percent, e.g. 10 = 10%
  created_at      timestamptz not null default now()
);

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role in ('rep','admin'));
$$;

-- New sign-ups: first one is the admin, the rest wait for approval.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform pg_advisory_xact_lock(424242);
  insert into public.profiles (id, email, name, role)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''),
          case when exists (select 1 from public.profiles where role = 'admin')
               then 'pending' else 'admin' end);
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- People may edit their own name/phone, but never their own role or commission.
create or replace function public.protect_profile() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    new.role := old.role;
    new.commission_rate := old.commission_rate;
    new.email := old.email;
  end if;
  return new;
end $$;
create trigger protect_profile before update on public.profiles
  for each row execute function public.protect_profile();

-- ---------- Locations (Key West, Miami, ...) ----------
create table public.locations (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  settings   jsonb not null default '{}'::jsonb,   -- business info, payment terms, default invoice #
  sort       int not null default 0,
  created_at timestamptz not null default now()
);

-- ---------- Hotels ----------
create table public.accounts (
  id              uuid primary key default gen_random_uuid(),
  location_id     uuid not null references public.locations(id) on delete cascade,
  rep_id          uuid references public.profiles(id) on delete set null,
  commission_rate numeric,                         -- optional per-hotel override
  data            jsonb not null default '{}'::jsonb,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  updated_by      uuid
);
create index on public.accounts (rep_id);
create index on public.accounts (location_id);

create or replace function public.can_see_account(aid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_member() and exists (
    select 1 from public.accounts a
    where a.id = aid and (public.is_admin() or a.rep_id = auth.uid()));
$$;

-- Reps can't reassign hotels or change commission; new hotels they add are theirs.
create or replace function public.protect_account() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    if tg_op = 'INSERT' then
      new.rep_id := auth.uid();
      new.commission_rate := null;
    else
      new.rep_id := old.rep_id;
      new.commission_rate := old.commission_rate;
      new.location_id := old.location_id;
    end if;
  end if;
  new.updated_at := now();
  new.updated_by := auth.uid();
  return new;
end $$;
create trigger protect_account before insert or update on public.accounts
  for each row execute function public.protect_account();

-- ---------- Invoices ----------
create table public.invoices (
  id          uuid primary key default gen_random_uuid(),
  account_id  uuid not null references public.accounts(id) on delete cascade,
  number      text not null default '',
  data        jsonb not null default '{}'::jsonb,   -- items, dates, tax, notes, status
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  created_by  uuid default auth.uid()
);
create index on public.invoices (account_id);

create or replace function public.touch() returns trigger
language plpgsql as $$ begin new.updated_at := now(); return new; end $$;
create trigger touch_invoice before update on public.invoices
  for each row execute function public.touch();

-- ---------- Payments (admin only; commission is paid on these) ----------
create table public.payments (
  id          uuid primary key default gen_random_uuid(),
  invoice_id  uuid not null references public.invoices(id) on delete cascade,
  account_id  uuid,
  rep_id      uuid,                 -- the rep who owned the hotel when the money came in
  amount      numeric not null,
  paid_on     date not null default current_date,
  ref         text not null default '',
  created_at  timestamptz not null default now(),
  created_by  uuid default auth.uid(),
  commission_approved_at timestamptz   -- set when the admin approves the commission; reps only see approved commission
);
create index on public.payments (invoice_id);
create index on public.payments (rep_id);

create or replace function public.fill_payment() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  select i.account_id into new.account_id from public.invoices i where i.id = new.invoice_id;
  if new.rep_id is null then
    select a.rep_id into new.rep_id from public.accounts a where a.id = new.account_id;
  end if;
  return new;
end $$;
create trigger fill_payment before insert on public.payments
  for each row execute function public.fill_payment();

-- ---------- Activity history ----------
create table public.activities (
  id          uuid primary key default gen_random_uuid(),
  account_id  uuid not null references public.accounts(id) on delete cascade,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  created_by  uuid default auth.uid()
);
create index on public.activities (account_id);

-- ---------- AI prospects ----------
create table public.leads (
  id          uuid primary key default gen_random_uuid(),
  location_id uuid not null references public.locations(id) on delete cascade,
  rep_id      uuid references public.profiles(id) on delete set null,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);

-- ---------- Email templates (admin edits, everyone uses) ----------
create table public.templates (
  id          uuid primary key default gen_random_uuid(),
  data        jsonb not null default '{}'::jsonb,
  sort        int not null default 0
);

-- ---------- Emails reps ask the admin to send ----------
create table public.email_requests (
  id          uuid primary key default gen_random_uuid(),
  account_id  uuid not null references public.accounts(id) on delete cascade,
  invoice_id  uuid references public.invoices(id) on delete set null,
  rep_id      uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  to_addr     text not null default '',
  cc          text not null default '',
  subject     text not null default '',
  body        text not null default '',
  status      text not null default 'pending'
              check (status in ('pending','sent','returned','cancelled')),
  admin_note  text not null default '',
  created_at  timestamptz not null default now(),
  decided_at  timestamptz,
  decided_by  uuid
);
create index on public.email_requests (status);

create or replace function public.protect_email_request() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    if tg_op = 'INSERT' then
      new.rep_id := auth.uid(); new.status := 'pending';
      new.admin_note := ''; new.decided_at := null; new.decided_by := null;
    else
      new.rep_id := old.rep_id; new.account_id := old.account_id;
      new.admin_note := old.admin_note; new.decided_at := old.decided_at; new.decided_by := old.decided_by;
      if new.status not in ('pending','cancelled') then new.status := old.status; end if;
    end if;
  end if;
  return new;
end $$;
create trigger protect_email_request before insert or update on public.email_requests
  for each row execute function public.protect_email_request();

-- ---------- Admin-only secrets (e.g. the Claude API key) ----------
create table public.app_secrets (
  key   text primary key,
  value text not null default ''
);

-- ---------- Default invoice numbers, handed out one at a time ----------
create or replace function public.take_default_invoice_number(loc uuid) returns text
language plpgsql security definer set search_path = public as $$
declare cur text; m text[]; nxt text;
begin
  if not public.is_member() then raise exception 'not allowed'; end if;
  select coalesce(settings->>'nextInvNo','1001') into cur from public.locations where id = loc for update;
  if cur is null then raise exception 'unknown location'; end if;
  m := regexp_match(cur, '^(.*?)(\d+)$');
  if m is null then return cur; end if;
  nxt := m[1] || lpad(((m[2])::bigint + 1)::text, length(m[2]), '0');
  update public.locations set settings = jsonb_set(settings, '{nextInvNo}', to_jsonb(nxt)) where id = loc;
  return cur;
end $$;

-- =====================================================================
--  Row Level Security: the rules above, enforced on every request
-- =====================================================================
alter table public.profiles       enable row level security;
alter table public.locations      enable row level security;
alter table public.accounts       enable row level security;
alter table public.invoices       enable row level security;
alter table public.payments       enable row level security;
alter table public.activities     enable row level security;
alter table public.leads          enable row level security;
alter table public.templates      enable row level security;
alter table public.email_requests enable row level security;
alter table public.app_secrets    enable row level security;

-- profiles
create policy "see self, admin sees all" on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());
create policy "edit self, admin edits all" on public.profiles for update to authenticated
  using (id = auth.uid() or public.is_admin()) with check (id = auth.uid() or public.is_admin());
create policy "admin removes people" on public.profiles for delete to authenticated
  using (public.is_admin() and id <> auth.uid());

-- locations
create policy "members read locations" on public.locations for select to authenticated using (public.is_member());
create policy "admin manages locations" on public.locations for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- accounts
create policy "read own hotels" on public.accounts for select to authenticated
  using (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "add hotels" on public.accounts for insert to authenticated
  with check (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "edit own hotels" on public.accounts for update to authenticated
  using (public.is_admin() or (public.is_member() and rep_id = auth.uid()))
  with check (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "admin deletes hotels" on public.accounts for delete to authenticated using (public.is_admin());

-- invoices
create policy "read invoices" on public.invoices for select to authenticated using (public.can_see_account(account_id));
create policy "add invoices" on public.invoices for insert to authenticated with check (public.can_see_account(account_id));
create policy "edit invoices" on public.invoices for update to authenticated
  using (public.can_see_account(account_id)) with check (public.can_see_account(account_id));
create policy "admin deletes invoices" on public.invoices for delete to authenticated using (public.is_admin());

-- payments
create policy "read payments" on public.payments for select to authenticated
  using (public.is_admin() or (public.is_member() and (rep_id = auth.uid() or public.can_see_account(account_id))));
create policy "admin records payments" on public.payments for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- activities
create policy "read history" on public.activities for select to authenticated using (public.can_see_account(account_id));
create policy "add history" on public.activities for insert to authenticated with check (public.can_see_account(account_id));
create policy "delete own history" on public.activities for delete to authenticated
  using (public.is_admin() or (created_by = auth.uid() and public.can_see_account(account_id)));

-- leads
create policy "read leads" on public.leads for select to authenticated
  using (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "add leads" on public.leads for insert to authenticated
  with check (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "edit leads" on public.leads for update to authenticated
  using (public.is_admin() or (public.is_member() and rep_id = auth.uid()))
  with check (public.is_admin() or (public.is_member() and rep_id = auth.uid()));
create policy "admin deletes leads" on public.leads for delete to authenticated using (public.is_admin());

-- templates
create policy "members read templates" on public.templates for select to authenticated using (public.is_member());
create policy "admin manages templates" on public.templates for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- email requests
create policy "read email requests" on public.email_requests for select to authenticated
  using (public.is_admin() or rep_id = auth.uid());
create policy "reps request emails" on public.email_requests for insert to authenticated
  with check (public.is_admin() or (public.can_see_account(account_id) and rep_id = auth.uid()));
create policy "edit email requests" on public.email_requests for update to authenticated
  using (public.is_admin() or (rep_id = auth.uid() and status in ('pending','returned')))
  with check (public.is_admin() or rep_id = auth.uid());
create policy "admin deletes email requests" on public.email_requests for delete to authenticated using (public.is_admin());

-- secrets
create policy "admin only" on public.app_secrets for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- ---------- Access for signed-in users only (never anonymous visitors) ----------
revoke all on all tables in schema public from anon;
grant select, insert, update, delete on all tables in schema public to authenticated;
revoke execute on all functions in schema public from anon, public;
grant execute on function public.is_admin(), public.is_member(), public.can_see_account(uuid),
  public.take_default_invoice_number(uuid) to authenticated;

-- ---------- Team invites ----------
-- Team invites: the admin adds people in the app (Team -> + Add team member).
-- When someone signs up with an invited email, they are approved automatically
-- with the role and commission the admin chose. Safe to run more than once.
create table if not exists public.team_invites (
  email           text primary key,            -- always stored lower-case
  name            text not null default '',
  role            text not null default 'rep' check (role in ('rep','admin')),
  commission_rate numeric not null default 0,
  created_at      timestamptz not null default now(),
  created_by      uuid default auth.uid()
);
alter table public.team_invites enable row level security;
drop policy if exists "admin only" on public.team_invites;
create policy "admin only" on public.team_invites for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
revoke all on public.team_invites from anon;
grant select, insert, update, delete on public.team_invites to authenticated;

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare inv public.team_invites;
begin
  perform pg_advisory_xact_lock(424242);
  if not exists (select 1 from public.profiles where role = 'admin') then
    insert into public.profiles (id, email, name, role)
    values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''), 'admin');
    return new;
  end if;
  select * into inv from public.team_invites where email = lower(new.email);
  if found then
    insert into public.profiles (id, email, name, role, commission_rate)
    values (new.id, new.email,
            coalesce(nullif(new.raw_user_meta_data->>'name', ''), inv.name),
            inv.role, inv.commission_rate);
    delete from public.team_invites where email = inv.email;
  else
    insert into public.profiles (id, email, name, role)
    values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''), 'pending');
  end if;
  return new;
end $$;

-- ---------- Usernames ----------
-- Usernames: people can sign in with a username OR their email.
-- Safe to run more than once. Run AFTER supabase-team-invites.sql.
alter table public.profiles add column if not exists username text;
do $$ begin
  alter table public.profiles add constraint username_format
    check (username is null or username ~ '^[a-z0-9][a-z0-9._-]{2,29}$');
exception when duplicate_object then null; end $$;
create unique index if not exists profiles_username_key on public.profiles (username);

-- Find the email behind a username so the sign-in screen can log in with it.
-- Returns nothing for unknown usernames. The password is still required.
create or replace function public.email_for_login(login text) returns text
language sql stable security definer set search_path = public as $$
  select email from public.profiles where username = lower(trim(login)) limit 1;
$$;

-- Lets the sign-up screen say "that username is taken" before creating the account.
create or replace function public.username_available(u text) returns boolean
language sql stable security definer set search_path = public as $$
  select not exists (select 1 from public.profiles where username = lower(trim(u)));
$$;

revoke execute on function public.email_for_login(text), public.username_available(text) from public;
grant execute on function public.email_for_login(text), public.username_available(text) to anon, authenticated;

-- New accounts: first sign-up is admin, invited emails are approved automatically,
-- everyone else waits for approval. The chosen username is saved if it is valid and free.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare inv public.team_invites; uname text;
begin
  perform pg_advisory_xact_lock(424242);
  uname := lower(trim(coalesce(new.raw_user_meta_data->>'username', '')));
  if uname !~ '^[a-z0-9][a-z0-9._-]{2,29}$' or exists (select 1 from public.profiles where username = uname) then
    uname := null;
  end if;
  if not exists (select 1 from public.profiles where role = 'admin') then
    insert into public.profiles (id, email, name, role, username)
    values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''), 'admin', uname);
    return new;
  end if;
  select * into inv from public.team_invites where email = lower(new.email);
  if found then
    insert into public.profiles (id, email, name, role, commission_rate, username)
    values (new.id, new.email, coalesce(nullif(new.raw_user_meta_data->>'name', ''), inv.name),
            inv.role, inv.commission_rate, uname);
    delete from public.team_invites where email = inv.email;
  else
    insert into public.profiles (id, email, name, role, username)
    values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''), 'pending', uname);
  end if;
  return new;
end $$;

-- ---------- Starting data ----------
insert into public.locations (name, sort) values ('Key West', 0);
