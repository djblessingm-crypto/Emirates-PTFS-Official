-- Etihad Airways PTFS: shared flight media gallery
create table if not exists public.flight_media (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 100),
  media_url text not null,
  caption text not null default '',
  media_type text not null check (media_type in ('image','video','link')),
  posted_by_role text not null,
  created_at timestamptz not null default now()
);
alter table public.flight_media enable row level security;
-- The website backend accesses this table using the Supabase server secret.
-- Keep the server secret in Render environment variables only.
