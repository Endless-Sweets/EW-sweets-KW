-- Permanent Gmail connection (used only by the "gmail" Edge Function).
-- No one can read this table from the app; only the server function can.
create table if not exists public.gmail_connection (
  id int primary key default 1 check (id = 1),
  email text,
  refresh_token text not null,
  scope text,
  updated_at timestamptz default now()
);
alter table public.gmail_connection enable row level security;
revoke all on public.gmail_connection from anon, authenticated;
grant select, insert, update, delete on public.gmail_connection to service_role;
notify pgrst, 'reload schema';
