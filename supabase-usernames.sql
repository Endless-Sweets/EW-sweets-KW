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
