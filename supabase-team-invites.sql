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
