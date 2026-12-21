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


-- Shared staff workspace: announcements, tasks and reports.
create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 100),
  body text not null check (char_length(body) between 1 and 2000),
  created_by_role text not null check (created_by_role in ('chief executive officer', 'founder', 'staff', 'vchm', 'hr')),
  created_at timestamptz not null default now()
);

create table if not exists public.tasks (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 100),
  description text not null default '',
  assigned_role text not null check (assigned_role in ('chief executive officer', 'founder', 'staff', 'vchm', 'hr')),
  status text not null default 'not_started' check (status in ('not_started', 'in_progress', 'completed')),
  created_by_role text not null check (created_by_role in ('chief executive officer', 'founder', 'staff', 'vchm', 'hr')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.reports (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 100),
  body text not null check (char_length(body) between 1 and 3000),
  submitted_by_role text not null check (submitted_by_role in ('chief executive officer', 'founder', 'staff', 'vchm', 'hr')),
  status text not null default 'pending' check (status in ('pending', 'approved', 'revision_requested')),
  reviewed_by_role text,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

alter table public.announcements enable row level security;
alter table public.tasks enable row level security;
alter table public.reports enable row level security;

-- The browser has no direct table access. The trusted Render backend uses its
-- server-only Supabase secret key and enforces role permissions in server.js.
revoke all on table public.announcements, public.tasks, public.reports from anon, authenticated;
grant all privileges on table public.announcements, public.tasks, public.reports to service_role;
