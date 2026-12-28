-- Invite-only signup. The coach creates one-use codes; the account function checks and uses
-- them up when somebody signs up (nothing in the browser can skip that).
begin;

create function private.new_invite_code() returns text
language sql volatile set search_path = '' as $$
  -- 8 characters from 32 that can't be mistaken for each other (no I, L, O or U)
  select string_agg(substr('0123456789ABCDEFGHJKMNPQRSTVWXYZ', (get_byte(b, i) & 31) + 1, 1), '')
  from (select extensions.gen_random_bytes(8) as b) r, generate_series(0, 7) i
$$;
revoke all on function private.new_invite_code() from public, anon;
grant execute on function private.new_invite_code() to authenticated, service_role;

create table public.invites (
  code text primary key default private.new_invite_code(),
  note text check (length(note) <= 60),
  created_by uuid not null default auth.uid() references public.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '14 days',
  used_at timestamptz,
  used_by uuid references public.users(id) on delete set null
);
create index invites_created_by on public.invites (created_by);
create index invites_used_by on public.invites (used_by);

alter table public.invites enable row level security;
revoke all on public.invites from anon, authenticated;
grant select, delete, insert (note) on public.invites to authenticated;
grant all on public.invites to service_role;
create policy invites_coach on public.invites for all to authenticated
  using ((select private.is_admin())) with check ((select private.is_admin()));

commit;
