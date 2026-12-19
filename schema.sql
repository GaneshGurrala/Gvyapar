-- G Vyaapar : Supabase setup. Safe to run again: it will not delete any data.
-- Run this whole file in Supabase > SQL Editor.
create table if not exists public.hosts(user_id uuid primary key references auth.users(id) on delete cascade);
create table if not exists public.companies(id uuid primary key default gen_random_uuid(), name text not null, created_at timestamptz not null default now());
create table if not exists public.members(company_id uuid not null references public.companies(id) on delete cascade, user_id uuid not null references auth.users(id) on delete cascade, primary key(company_id,user_id));
create table if not exists public.books(company_id uuid primary key references public.companies(id) on delete cascade, data jsonb not null default '{}'::jsonb, version int not null default 0, updated_at timestamptz not null default now());

alter table public.hosts enable row level security;
alter table public.companies enable row level security;
alter table public.members enable row level security;
alter table public.books enable row level security;

create or replace function public.is_host() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from public.hosts where user_id=auth.uid()) $$;
create or replace function public.is_member(cid uuid) returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from public.members where company_id=cid and user_id=auth.uid()) $$;

drop policy if exists hosts_self on public.hosts;
create policy hosts_self on public.hosts for select to authenticated using (user_id=auth.uid());
drop policy if exists companies_read on public.companies;
create policy companies_read on public.companies for select to authenticated using (public.is_host() or public.is_member(id));
drop policy if exists companies_host_write on public.companies;
create policy companies_host_write on public.companies for all to authenticated using (public.is_host()) with check (public.is_host());
drop policy if exists members_read on public.members;
create policy members_read on public.members for select to authenticated using (public.is_host() or user_id=auth.uid());
drop policy if exists books_read on public.books;
create policy books_read on public.books for select to authenticated using (public.is_host() or public.is_member(company_id));
drop policy if exists books_insert on public.books;
create policy books_insert on public.books for insert to authenticated with check (public.is_host() or public.is_member(company_id));
drop policy if exists books_update on public.books;
create policy books_update on public.books for update to authenticated using (public.is_host() or public.is_member(company_id)) with check (public.is_host() or public.is_member(company_id));

create or replace function public.create_company(p_name text, p_email text) returns uuid language plpgsql security definer set search_path=public,auth as $$
declare uid uuid; cid uuid;
begin
  if not public.is_host() then raise exception 'Only the host can create companies'; end if;
  select id into uid from auth.users where lower(email)=lower(p_email);
  if uid is null then raise exception 'No login exists for this email. Create the user first in Supabase > Authentication > Users.'; end if;
  insert into public.companies(name) values (p_name) returning id into cid;
  insert into public.members(company_id,user_id) values (cid,uid);
  insert into public.books(company_id) values (cid);
  return cid;
end $$;

create or replace function public.add_member(p_company uuid, p_email text) returns void language plpgsql security definer set search_path=public,auth as $$
declare uid uuid;
begin
  if not public.is_host() then raise exception 'Only the host can add logins'; end if;
  select id into uid from auth.users where lower(email)=lower(p_email);
  if uid is null then raise exception 'No login exists for this email. Create the user first in Supabase > Authentication > Users.'; end if;
  insert into public.members(company_id,user_id) values (p_company,uid) on conflict do nothing;
end $$;

revoke all on function public.create_company(text,text) from public, anon;
revoke all on function public.add_member(uuid,text) from public, anon;
grant execute on function public.create_company(text,text) to authenticated;
grant execute on function public.add_member(uuid,text) to authenticated;

-- AFTER creating your own login (Authentication > Users > Add user), make yourself the host.
-- Replace the email below with yours and run this line:
-- insert into public.hosts(user_id) select id from auth.users where lower(email)=lower('ganeshkanna7095@gmail.com');
