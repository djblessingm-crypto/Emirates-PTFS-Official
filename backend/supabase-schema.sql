-- Etihad PTFS: private staff session storage
-- Run this once in Supabase SQL Editor.
create table if not exists public.staff_sessions (
  token_hash text primary key,
  role text not null check (role in ('chief executive officer', 'founder', 'staff', 'vchm', 'hr')),
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

alter table public.staff_sessions enable row level security;

-- No client-facing policies are created. Only the trusted backend secret key
-- may read, insert, or delete session records.
revoke all on table public.staff_sessions from anon, authenticated;

-- Explicitly allow the trusted backend's secret key (service_role) to manage sessions.
grant all privileges on table public.staff_sessions to service_role;
