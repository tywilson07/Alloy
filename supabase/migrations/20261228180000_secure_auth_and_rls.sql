-- Alloy: move logins to Supabase Auth and lock every table down with row level security.
--
-- public.users.id stays the key everything hangs off; each person's auth.users row is created
-- with that SAME id, so auth.uid() = users.id and no existing data has to be rewritten.
--
-- Deploy together with the matching index.html and the `account` / `send-push` Edge Functions:
-- older copies of the app stop working the moment this runs.

begin;

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated, service_role;

-- ── Old passwords ─────────────────────────────────────────────────────────────
-- Unsalted SHA-256, and publicly readable until now, so they are never accepted again: everyone
-- sets a new password by email. Parked out of the API's reach only so a rollback is possible;
-- drop private.legacy_password_hashes once the switch has settled.
create table private.legacy_password_hashes as select id, password_hash from public.users;
revoke all on private.legacy_password_hashes from public, anon, authenticated;
alter table public.users drop column password_hash;

-- Outstanding reset links were readable too. From here on only a hash of each token is stored.
delete from public.password_resets;
alter table public.password_resets rename column token to token_hash;

-- ── Attempt limits for login / signup / reset (used by the account function) ──
create table private.rate_events (key text not null, at timestamptz not null default now());
create index rate_events_key_at on private.rate_events (key, at);
revoke all on private.rate_events from public, anon, authenticated;

create function public.hit_rate_limit(p_key text, p_max int, p_window_seconds int)
returns boolean language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  perform pg_advisory_xact_lock(hashtextextended(p_key, 0));
  delete from private.rate_events where at < now() - interval '1 day';
  select count(*) into n from private.rate_events
    where key = p_key and at > now() - make_interval(secs => p_window_seconds);
  if n >= p_max then return true; end if;
  insert into private.rate_events (key) values (p_key);
  return false;
end $$;
revoke all on function public.hit_rate_limit(text,int,int) from public, anon, authenticated;
grant execute on function public.hit_rate_limit(text,int,int) to service_role;

-- ── Helpers for the policies (security definer so they don't recurse into RLS) ──
create function private.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.users where id = auth.uid() and role = 'admin')
$$;
create function private.is_admin_user(p_user uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.users where id = p_user and role = 'admin')
$$;
create function private.in_conversation(p_conv uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.conversation_participants
                 where conversation_id = p_conv and user_id = auth.uid())
$$;
create function private.created_conversation(p_conv uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.conversations where id = p_conv and created_by = auth.uid())
$$;
-- Both people were in this group/Partner WOD, and the caller actually joined it.
create function private.shares_group_session(p_session bigint, p_user uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.cf_group_sessions
                 where id = p_session and auth.uid() = any(joined_ids) and p_user = any(joined_ids))
$$;
revoke all on all functions in schema private from public, anon;
grant execute on all functions in schema private to authenticated, service_role;

-- ── Clean slate: nobody signed out can touch a table ──────────────────────────
do $$ declare r record; begin
  for r in select schemaname, tablename, policyname from pg_policies where schemaname = 'public' loop
    execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename);
  end loop;
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
    execute format('revoke all on public.%I from anon, authenticated', r.tablename);
    execute format('grant select, insert, update, delete on public.%I to authenticated', r.tablename);
    execute format('grant all on public.%I to service_role', r.tablename);
  end loop;
end $$;
-- Tables added later start closed instead of open.
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke all on sequences from anon;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;

-- ── Server-only ───────────────────────────────────────────────────────────────
revoke all on public.password_resets from authenticated;

-- ── Users ─────────────────────────────────────────────────────────────────────
-- Accounts, emails and usernames are only written by the account function. Role is only ever
-- changed from the Supabase dashboard.
revoke insert, update, delete on public.users from authenticated;
grant update (display_name, monthly_goal, tour_completed) on public.users to authenticated;
create policy users_select on public.users for select to authenticated
  using (id = (select auth.uid()) or (select private.is_admin()));
create policy users_update on public.users for update to authenticated
  using (id = (select auth.uid()) or (select private.is_admin()))
  with check (id = (select auth.uid()) or (select private.is_admin()));

-- Names are drawn straight into the page in many places, so keep markup out of them at the source.
create function private.tidy_names() returns trigger language plpgsql set search_path = '' as $$
begin
  new.display_name := nullif(btrim(left(replace(regexp_replace(new.display_name, '[<>"`\\]', '', 'g'), '''', '’'), 60)), '');
  return new;
end $$;
create trigger tidy_names before insert or update of display_name on public.users
  for each row execute function private.tidy_names();
update public.users set display_name = display_name where display_name is not null;

-- Names only, for people who are signed in (message sender names, group WOD invites).
create function public.user_directory()
returns table (id uuid, username text, display_name text, role text)
language sql stable security definer set search_path = '' as $$
  select u.id, u.username, u.display_name, u.role from public.users u
  where exists (select 1 from public.users me where me.id = auth.uid())
$$;
revoke all on function public.user_directory() from public, anon;
grant execute on function public.user_directory() to authenticated;

-- ── Personal data: yours, or your coach's to manage ───────────────────────────
do $$ declare t text; begin
  foreach t in array array['workouts','maxes','monthly_goal_records','body_weight','activity_log',
    'program_assignments','wod_program_assignments','workout_schedule_overrides','wod_schedule_overrides'] loop
    execute format($p$create policy %I on public.%I for all to authenticated
      using (user_id = (select auth.uid()) or (select private.is_admin()))
      with check (user_id = (select auth.uid()) or (select private.is_admin()))$p$, t||'_own_or_coach', t);
  end loop;
end $$;

-- Scores: as above, plus either partner may log the shared score for everyone who joined.
create policy cf_scores_select on public.cf_scores for select to authenticated
  using (user_id = (select auth.uid()) or (select private.is_admin())
         or (session_id is not null and private.shares_group_session(session_id, user_id)));
create policy cf_scores_insert on public.cf_scores for insert to authenticated
  with check (user_id = (select auth.uid()) or (select private.is_admin())
         or (session_id is not null and private.shares_group_session(session_id, user_id)));
create policy cf_scores_update on public.cf_scores for update to authenticated
  using (user_id = (select auth.uid()) or (select private.is_admin()))
  with check (user_id = (select auth.uid()) or (select private.is_admin()));
create policy cf_scores_delete on public.cf_scores for delete to authenticated
  using (user_id = (select auth.uid()) or (select private.is_admin()));

-- ── Assigned by the coach ─────────────────────────────────────────────────────
do $$ declare t text; begin
  foreach t in array array['workout_assignments','cf_wod_assignments'] loop
    execute format($p$create policy %I on public.%I for all to authenticated
      using ((select private.is_admin())) with check ((select private.is_admin()))$p$, t||'_coach', t);
    execute format($p$create policy %I on public.%I for select to authenticated
      using (assigned_to = (select auth.uid()))$p$, t||'_athlete_read', t);
    execute format($p$create policy %I on public.%I for delete to authenticated
      using (assigned_to = (select auth.uid()))$p$, t||'_athlete_remove', t);
  end loop;
end $$;
create policy workout_coach_notes_coach on public.workout_coach_notes for all to authenticated
  using ((select private.is_admin())) with check ((select private.is_admin()));
create policy workout_coach_notes_athlete_read on public.workout_coach_notes for select to authenticated
  using (athlete_id = (select auth.uid()));

-- ── Libraries: programs, templates, exercises, WODs, movements ────────────────
create policy programs_select on public.programs for select to authenticated
  using (is_preset or created_by = (select auth.uid()) or (select private.is_admin())
         or exists (select 1 from public.program_assignments a
                    where a.program_id = programs.id and a.user_id = (select auth.uid())));
create policy wod_programs_select on public.wod_programs for select to authenticated
  using (is_preset or created_by = (select auth.uid()) or (select private.is_admin())
         or exists (select 1 from public.wod_program_assignments a
                    where a.program_id = wod_programs.id and a.user_id = (select auth.uid())));
create policy exercises_select on public.exercises for select to authenticated using (true);

do $$ declare t text; begin
  foreach t in array array['programs','wod_programs','exercises'] loop
    execute format($p$create policy %I on public.%I for insert to authenticated
      with check ((select private.is_admin()) or (created_by = (select auth.uid()) and is_preset is not true))$p$, t||'_insert', t);
    execute format($p$create policy %I on public.%I for update to authenticated
      using ((select private.is_admin()) or (created_by = (select auth.uid()) and is_preset is not true))
      with check ((select private.is_admin()) or (created_by = (select auth.uid()) and is_preset is not true))$p$, t||'_update', t);
    execute format($p$create policy %I on public.%I for delete to authenticated
      using ((select private.is_admin()) or (created_by = (select auth.uid()) and is_preset is not true))$p$, t||'_delete', t);
  end loop;
end $$;
create policy workout_templates_own_or_coach on public.workout_templates for all to authenticated
  using (created_by = (select auth.uid()) or (select private.is_admin()))
  with check (created_by = (select auth.uid()) or (select private.is_admin()));

create policy cf_wods_own_or_coach on public.cf_wods for all to authenticated
  using (user_id = (select auth.uid()) or (select private.is_admin()))
  with check (user_id = (select auth.uid()) or (select private.is_admin()));
create policy cf_wods_public_read on public.cf_wods for select to authenticated using (is_public);
create policy cf_movements_own_or_coach on public.cf_movements for all to authenticated
  using (user_id = (select auth.uid()) or (select private.is_admin()))
  with check (user_id = (select auth.uid()) or (select private.is_admin()));
create policy cf_movements_gym_read on public.cf_movements for select to authenticated using (gym_wide);

-- ── Live timer + group WODs ───────────────────────────────────────────────────
create policy cf_live_session_own on public.cf_live_session for all to authenticated
  using (user_id = (select auth.uid())::text) with check (user_id = (select auth.uid())::text);

revoke update, delete on public.cf_group_sessions from authenticated;
grant update (joined_ids, status, start_at, final_score, stopped_elapsed) on public.cf_group_sessions to authenticated;
create policy cf_group_sessions_select on public.cf_group_sessions for select to authenticated
  using (host_id = (select auth.uid()) or (select auth.uid()) = any(participant_ids));
create policy cf_group_sessions_insert on public.cf_group_sessions for insert to authenticated
  with check (host_id = (select auth.uid()) and (select auth.uid()) = any(participant_ids)
              and joined_ids <@ array[(select auth.uid())]);
create policy cf_group_sessions_update on public.cf_group_sessions for update to authenticated
  using ((select auth.uid()) = any(participant_ids))
  with check ((select auth.uid()) = any(participant_ids) and joined_ids <@ participant_ids);

-- You can only add yourself to joined_ids, never sign somebody else up.
create function private.guard_group_join() returns trigger language plpgsql set search_path = '' as $$
begin
  if auth.uid() is not null and exists (
    select 1 from unnest(new.joined_ids) j where j <> all(old.joined_ids) and j <> auth.uid()
  ) then raise exception 'You can only join a session as yourself' using errcode = '42501'; end if;
  return new;
end $$;
create trigger guard_group_join before update on public.cf_group_sessions
  for each row execute function private.guard_group_join();

-- ── Messages ──────────────────────────────────────────────────────────────────
revoke update, delete on public.conversations, public.conversation_participants from authenticated;
create policy conversations_select on public.conversations for select to authenticated
  using (created_by = (select auth.uid()) or private.in_conversation(id));
create policy conversations_insert on public.conversations for insert to authenticated
  with check (created_by = (select auth.uid()));
create policy participants_select on public.conversation_participants for select to authenticated
  using (user_id = (select auth.uid()) or private.in_conversation(conversation_id)
         or private.created_conversation(conversation_id));
-- Coach can message anyone; athletes can only start a conversation with a coach.
create policy participants_insert on public.conversation_participants for insert to authenticated
  with check (private.created_conversation(conversation_id)
              and (user_id = (select auth.uid()) or (select private.is_admin()) or private.is_admin_user(user_id)));

revoke update, delete on public.messages from authenticated;
grant update (read_at) on public.messages to authenticated;
create policy messages_select on public.messages for select to authenticated
  using (private.in_conversation(conversation_id));
create policy messages_insert on public.messages for insert to authenticated
  with check (sender_id = (select auth.uid()) and private.in_conversation(conversation_id));
create policy messages_mark_read on public.messages for update to authenticated
  using (sender_id <> (select auth.uid()) and private.in_conversation(conversation_id))
  with check (sender_id <> (select auth.uid()) and private.in_conversation(conversation_id));

-- ── Push notifications ────────────────────────────────────────────────────────
create policy push_subscriptions_own on public.push_subscriptions for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
-- One device can change hands between accounts, which plain RLS would (rightly) refuse.
create function public.claim_push_subscription(p_endpoint text, p_p256dh text, p_auth text, p_user_agent text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Not signed in' using errcode = '42501'; end if;
  insert into public.push_subscriptions (user_id, endpoint, p256dh, auth, user_agent)
  values (auth.uid(), p_endpoint, p_p256dh, p_auth, p_user_agent)
  on conflict (endpoint) do update set user_id = excluded.user_id, p256dh = excluded.p256dh,
    auth = excluded.auth, user_agent = excluded.user_agent;
end $$;
revoke all on function public.claim_push_subscription(text,text,text,text) from public, anon;
grant execute on function public.claim_push_subscription(text,text,text,text) to authenticated;

-- ── TV board (?tv=...), which has no login ────────────────────────────────────
-- Read-only, recent sessions only, and nothing but what the board draws.
create function public.tv_solo(p_username text) returns json
language sql stable security definer set search_path = '' as $$
  select json_build_object('found', u.id is not null, 'state', l.state, 'updated_at', l.updated_at)
  from (select 1) one
  left join public.users u on u.username = lower(p_username)
  left join public.cf_live_session l on l.user_id = u.id::text and l.updated_at > now() - interval '6 hours'
$$;
create function public.tv_group(p_session bigint) returns json
language sql stable security definer set search_path = '' as $$
  select json_build_object(
    'id', s.id, 'format', s.format, 'wod_name', s.wod_name, 'participant_ids', s.participant_ids,
    'names', (select json_object_agg(u.id, coalesce(u.display_name, u.username))
              from public.users u where u.id = any(s.participant_ids)),
    'rows', (select coalesce(json_agg(json_build_object('user_id', l.user_id, 'state', l.state, 'updated_at', l.updated_at)), '[]')
             from public.cf_live_session l
             where l.session_id = s.id and l.user_id = any(s.participant_ids::text[])))
  from public.cf_group_sessions s
  where s.id = p_session and s.created_at > now() - interval '6 hours'
$$;
revoke all on function public.tv_solo(text), public.tv_group(bigint) from public;
grant execute on function public.tv_solo(text), public.tv_group(bigint) to anon, authenticated;

-- Group WOD invites and synced starts listen to this table, but it was never published.
alter publication supabase_realtime add table public.cf_group_sessions;

commit;
