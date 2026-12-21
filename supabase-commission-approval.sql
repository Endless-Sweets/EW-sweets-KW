-- Run once in Supabase (SQL Editor -> paste -> Run).
-- Adds commission approval: salespeople only see commission after the admin approves it.
alter table public.payments add column if not exists commission_approved_at timestamptz;
