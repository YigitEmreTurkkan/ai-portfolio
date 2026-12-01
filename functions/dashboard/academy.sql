-- T4 Academy applications (form on academy.groupt4.com), shown in yigitemreturkkan.com/dashboard.
-- Personal data: RLS on with no policies and a private bucket, so only the service role key can read it.
create table if not exists public.academy_applications (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  ad text not null,
  soyad text not null,
  email text not null,
  telefon text not null default '',
  universite text not null default '',
  bolum text not null default '',
  sinif text not null default '',
  sigorta text not null default '',
  program text not null default '',
  linkedin text not null default '',
  portfolyo text not null default '',
  tanitim text not null default '',
  cv_path text,
  cv_name text,
  durum text not null default 'yeni',
  note text not null default '',
  sorumlu text not null default ''
);
alter table public.academy_applications add column if not exists sorumlu text not null default '';
create index if not exists academy_applications_created on public.academy_applications (created_at desc);
alter table public.academy_applications enable row level security;
revoke all on public.academy_applications from public, anon, authenticated;
grant all on public.academy_applications to service_role;

insert into storage.buckets (id, name, public, file_size_limit)
values ('academy-cv', 'academy-cv', false, 5242880)
on conflict (id) do nothing;
