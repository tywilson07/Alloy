-- Each person's own finish in a group WOD: {user id: seconds}, or -1 if they left without finishing.
alter table public.cf_group_sessions add column finishes jsonb not null default '{}';

-- One statement, so two people finishing at the same moment can't overwrite each other, and
-- whoever is last ends the WOD. This is the only way to write finishes: the caller must have
-- joined, and can only record themselves. p_seconds null takes back a finish tapped by mistake.
create function public.finish_group_wod(p_session bigint, p_seconds integer)
returns setof public.cf_group_sessions
language sql security definer set search_path = '' as $$
  update public.cf_group_sessions s set
    finishes = f.next,
    status = case when (select bool_and(f.next ? j::text) from unnest(s.joined_ids) j) then 'finished' else 'active' end
  from (select id, case when p_seconds is null then finishes - auth.uid()::text
                        else finishes || jsonb_build_object(auth.uid()::text, greatest(p_seconds, -1)) end as next
        from public.cf_group_sessions where id = p_session for update) f
  where s.id = f.id and s.status = 'active' and auth.uid() = any(s.joined_ids)
  returning s.*
$$;
revoke all on function public.finish_group_wod(bigint, integer) from public, anon;
grant execute on function public.finish_group_wod(bigint, integer) to authenticated;
