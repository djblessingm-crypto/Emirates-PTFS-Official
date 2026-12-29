-- Emirates PTFS booking request storage. Run once in the existing Supabase SQL Editor.
create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  booking_reference text not null unique,
  flight_code text not null,
  departure_airport text not null,
  destination_airport text not null,
  departure_date date not null,
  departure_time time not null,
  cabin_class text not null check (cabin_class in ('Economy','Business','First')),
  passenger_count integer not null check (passenger_count between 1 and 4),
  roblox_username text not null,
  discord_username text not null,
  notes text not null default '',
  status text not null default 'pending' check (status in ('pending','confirmed','declined','cancelled')),
  created_at timestamptz not null default now()
);
alter table public.bookings enable row level security;
-- No public policies. The backend writes using its private Supabase service key.
