-- Run once in Supabase -> SQL Editor
create table if not exists plots (
  seq bigint generated always as identity,
  id text primary key,
  zone text not null, zone_label text not null, size text not null,
  price bigint not null, monthly bigint not null,
  facing text not null default 'ទិសខាងកើត',
  status text not null default 'available' check (status in ('available','reserved','sold'))
);
create table if not exists plot_defaults (
  seq bigint generated always as identity,
  id text primary key,
  zone text not null, zone_label text not null, size text not null,
  price bigint not null, monthly bigint not null,
  facing text not null default 'ទិសខាងកើត'
);
create table if not exists gallery (
  id text primary key,
  title text not null, badge text not null default '', descr text not null default '',
  type text not null check (type in ('image','video')),
  category text not null default 'site',
  file text not null, src text not null,
  created_at timestamptz not null default now()
);
create table if not exists bookings (
  id text primary key,
  name text not null, phone text not null, plot_id text not null,
  payment text not null default '', type text not null default '',
  visit_date text not null default '', notes text not null default '',
  created_at timestamptz not null default now()
);
create table if not exists settings (
  id int primary key default 1 check (id = 1),
  data jsonb not null default '{}'::jsonb
);
insert into settings (id) values (1) on conflict do nothing;
create table if not exists admin_users (
  username text primary key, hash text not null,
  role text not null default 'staff' check (role in ('owner','staff'))
);
create table if not exists activity (
  id bigint generated always as identity primary key,
  t timestamptz not null default now(),
  u text not null default '-', a text not null, d text not null default '', ip text not null default ''
);
create table if not exists rate_hits (
  id bigint generated always as identity primary key,
  key text not null, ts timestamptz not null default now()
);
create index if not exists rate_hits_key_ts on rate_hits (key, ts);

-- Only the server (service role) may touch tables
alter table plots enable row level security;
alter table plot_defaults enable row level security;
alter table gallery enable row level security;
alter table bookings enable row level security;
alter table settings enable row level security;
alter table admin_users enable row level security;
alter table activity enable row level security;
alter table rate_hits enable row level security;

-- Public bucket (reads public; uploads only via server-signed URLs). 50 MB = free-plan max.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('gallery', 'gallery', true, 52428800,
  array['image/jpeg','image/png','image/webp','image/gif','video/mp4','video/webm'])
on conflict (id) do nothing;
