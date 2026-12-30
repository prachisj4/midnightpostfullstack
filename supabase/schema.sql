-- Midnight Post — Secure PostgreSQL Schema & Row Level Security (RLS)
-- Run this in Supabase SQL Editor.

create extension if not exists "pgcrypto";

-- 1. VAULTS TABLE
create table if not exists public.vaults (
  id uuid primary key default gen_random_uuid(),
  slug text unique not null check (slug ~ '^[a-z0-9-]{3,40}$'),
  vault_name text check (vault_name is null or char_length(vault_name) between 1 and 60),
  owner_name text not null check (char_length(owner_name) between 1 and 60),
  owner_token_hash text not null, -- SHA-256 hex hash of owner_token (never store plaintext)
  unlock_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

-- Backward-compatible migration if vaults table already exists:
alter table public.vaults
  add column if not exists vault_name text check (vault_name is null or char_length(vault_name) between 1 and 60);
alter table public.vaults
  alter column unlock_at set default now();

-- 2. LETTERS TABLE
create table if not exists public.letters (
  id uuid primary key default gen_random_uuid(),
  vault_id uuid not null references public.vaults(id) on delete cascade,
  sender_name text not null default 'Anonymous' check (char_length(sender_name) between 1 and 60),
  envelope_style text not null check (envelope_style in ('ivory','burgundy','navy','forest','charcoal')),
  seal_style text not null check (seal_style in ('gold','crimson','antique','obsidian')),
  ink_color text not null default '#1c1a19' check (ink_color in ('#1c1a19','#7a2330','#1e3a5f','#254534')),
  teaser text check (teaser is null or char_length(teaser) <= 120),
  body text not null check (char_length(body) between 1 and 4000),
  is_opened boolean not null default false,
  opened_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_letters_vault_id on public.letters(vault_id);

-- 3. ENABLE STRICT ROW LEVEL SECURITY (RLS)
-- All direct access from anon/authenticated browser keys is BLOCKED.
-- Only the hardened backend (using service_role key) interacts with these tables.
alter table public.vaults enable row level security;
alter table public.letters enable row level security;

revoke all on table public.vaults from anon, authenticated;
revoke all on table public.letters from anon, authenticated;

-- Explicit deny policies (defense in depth)
drop policy if exists "deny_all_vaults" on public.vaults;
create policy "deny_all_vaults" on public.vaults for all using (false) with check (false);

drop policy if exists "deny_all_letters" on public.letters;
create policy "deny_all_letters" on public.letters for all using (false) with check (false);

-- 4. PERSONALISED SHAREABLE LETTERS TABLE
create table if not exists public.personal_letters (
  id uuid primary key default gen_random_uuid(),
  slug text unique not null check (slug ~ '^[a-z0-9-]{3,40}$'),
  recipient_name text not null check (char_length(recipient_name) between 1 and 60),
  sender_name text not null default 'Best of 2026' check (char_length(sender_name) between 1 and 60),
  access_token_hash text not null,
  body text not null check (char_length(body) between 1 and 4000),
  created_at timestamptz not null default now()
);

create index if not exists idx_personal_letters_slug on public.personal_letters(slug);

alter table public.personal_letters enable row level security;
revoke all on table public.personal_letters from anon, authenticated;
drop policy if exists "deny_all_personal_letters" on public.personal_letters;
create policy "deny_all_personal_letters" on public.personal_letters for all using (false) with check (false);

-- 5. BASIC VISITOR COUNTER TABLES
create table if not exists public.site_stats (
  id text primary key,
  total_visits bigint not null default 0,
  updated_at timestamptz not null default now()
);

create table if not exists public.site_visitors (
  visitor_hash text primary key,
  first_seen timestamptz not null default now()
);

alter table public.site_stats enable row level security;
alter table public.site_visitors enable row level security;
revoke all on table public.site_stats from anon, authenticated;
revoke all on table public.site_visitors from anon, authenticated;
drop policy if exists "deny_all_site_stats" on public.site_stats;
create policy "deny_all_site_stats" on public.site_stats for all using (false) with check (false);
drop policy if exists "deny_all_site_visitors" on public.site_visitors;
create policy "deny_all_site_visitors" on public.site_visitors for all using (false) with check (false);
