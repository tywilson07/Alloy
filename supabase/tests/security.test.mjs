// Security checks against a LOCAL Supabase stack (never the live project): it creates and
// deletes made-up users. Needs API_URL, ANON_KEY, DB_CONTAINER, MAIL_LOG (file the fake email
// server appends to). Run: node --test supabase/tests/security.test.mjs
import {test, before} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash, randomUUID} from 'node:crypto';

const {API_URL = 'http://127.0.0.1:54321', ANON_KEY, DB_CONTAINER = 'supabase_db_sb', MAIL_LOG} = process.env;
if (!/127\.0\.0\.1|localhost/.test(API_URL)) throw new Error('Local stack only');
const run = randomUUID().slice(0, 6), PW = 'correct horse 1';
const sql = q => execFileSync('docker', ['exec', '-i', DB_CONTAINER, 'psql', '-U', 'postgres', '-Atq', '-v', 'ON_ERROR_STOP=1'], {input: q}).toString().trim();
const acct = async (action, body = {}, token) => {
  const r = await fetch(`${API_URL}/functions/v1/account`, {method: 'POST', headers: {'content-type': 'application/json', 'x-forwarded-for': `10.0.${Math.random()*255|0}.${Math.random()*255|0}`, authorization: `Bearer ${token || ANON_KEY}`}, body: JSON.stringify({action, ...body})});
  return {status: r.status, ...(await r.json())};
};
const api = async (token, path, method = 'GET', body) => {
  const r = await fetch(`${API_URL}/rest/v1/${path}`, {method, headers: {apikey: ANON_KEY, authorization: `Bearer ${token || ANON_KEY}`, 'content-type': 'application/json', prefer: 'return=representation'}, body: body && JSON.stringify(body)});
  const t = await r.text(); return {status: r.status, data: t ? JSON.parse(t) : null};
};
const denied = (r, what) => assert.ok(r.status >= 400 || (Array.isArray(r.data) && r.data.length === 0), `${what} should be refused: ${r.status} ${JSON.stringify(r.data)}`);
const ok = (r, what) => { assert.ok(r.status < 300 && (!Array.isArray(r.data) || r.data.length), `${what} should work: ${r.status} ${JSON.stringify(r.data)}`); return r.data; };
const mailFor = email => readFileSync(MAIL_LOG, 'utf8').trim().split('\n').map(l => JSON.parse(l)).filter(m => m.to === email).map(m => m.html.match(/reset=([\w-]+)/)[1]);

const P = {}; // coach, a, b
before(async () => {
  for (const [k, role] of [['coach', 'admin'], ['a', 'athlete'], ['b', 'athlete']]) {
    const name = `${k}${run}`, email = `${name}@example.test`;
    // Exactly like a real pre-switch account: a profile row with no login behind it.
    const id = sql(`insert into public.users (username,email,role) values ('${name}','${email}','${role}') returning id`);
    await acct('request-reset', {identifier: name});
    const s = await acct('confirm-reset', {token: mailFor(email).at(-1), password: PW});
    assert.equal(s.user_id, id, 'login keeps the original user id');
    P[k] = {id, name, email, token: s.access_token};
  }
});

test('signed-out visitors can reach no table', async () => {
  const tables = sql(`select tablename from pg_tables where schemaname='public'`).split('\n');
  assert.ok(tables.length >= 27);
  await Promise.all(tables.map(async t => {
    for (const m of ['GET', 'POST', 'PATCH', 'DELETE']) {
      const r = await api(null, m === 'GET' ? `${t}?limit=1` : m === 'POST' ? t : `${t}?created_at=not.is.null`, m, m === 'GET' || m === 'DELETE' ? undefined : {});
      assert.ok(r.status >= 400, `${m} ${t} → ${r.status}`);
    }
  }));
  assert.ok((await api(null, 'rpc/user_directory')).status >= 400);
  assert.ok((await api(null, 'rpc/hit_rate_limit', 'POST', {p_key: 'x', p_max: 1, p_window_seconds: 1})).status >= 400);
});

test('every table has row level security', () =>
  assert.equal(sql(`select count(*) from pg_class where relnamespace='public'::regnamespace and relkind='r' and not relrowsecurity`), '0'));

test('athletes keep to their own data; the coach reaches both', async () => {
  const {coach, a, b} = P, d = '2026-12-01';
  const rows = {
    workouts: {date: d, day_name: 'x'}, maxes: {name: 'Squat', value: 1, date: d}, monthly_goal_records: {year_month: '2026-12'},
    body_weight: {date: d, weight: 80}, activity_log: {date: d, activity_name: 'run'}, cf_scores: {wod_name: 'Fran', score: '3:00'},
    workout_schedule_overrides: {original_date: d, new_date: d}, wod_schedule_overrides: {original_date: d, new_date: d},
  };
  await Promise.all(Object.entries(rows).map(async ([t, row]) => {
    const mine = ok(await api(a.token, t, 'POST', {...row, user_id: a.id}), `${t} insert own`)[0];
    ok(await api(a.token, `${t}?id=eq.${mine.id}`), `${t} read own`);
    denied(await api(b.token, `${t}?id=eq.${mine.id}`), `${t} read other`);
    denied(await api(b.token, `${t}?id=eq.${mine.id}`, 'PATCH', {user_id: b.id}), `${t} steal`);
    denied(await api(b.token, `${t}?id=eq.${mine.id}`, 'DELETE'), `${t} delete other`);
    denied(await api(b.token, t, 'POST', {...row, user_id: a.id}), `${t} insert as other`);
    denied(await api(a.token, `${t}?id=eq.${mine.id}`, 'PATCH', {user_id: b.id}), `${t} hand to other`);
    ok(await api(coach.token, `${t}?id=eq.${mine.id}`), `${t} coach read`);
    ok(await api(a.token, `${t}?id=eq.${mine.id}`, 'DELETE'), `${t} delete own`);
  }));
});

test('profiles: no role changes, no reading others, names directory only', async () => {
  const {coach, a, b} = P;
  assert.equal((await api(a.token, 'users?select=*')).data.length, 1);
  denied(await api(a.token, `users?id=eq.${a.id}`, 'PATCH', {role: 'admin'}), 'self-promotion');
  denied(await api(a.token, `users?id=eq.${a.id}`, 'PATCH', {email: 'x@example.test'}), 'direct email change');
  denied(await api(a.token, `users?id=eq.${b.id}`, 'PATCH', {display_name: 'hacked'}), 'renaming someone');
  denied(await api(a.token, 'users', 'POST', {username: 'z' + run, role: 'admin'}), 'inserting an admin');
  ok(await api(a.token, `users?id=eq.${a.id}`, 'PATCH', {display_name: `<img src=x onerror="alert(1)">O'Brien`}), 'rename self');
  assert.equal((await api(a.token, `users?id=eq.${a.id}`)).data[0].display_name, 'img src=x onerror=alert(1)O’Brien');
  ok(await api(coach.token, `users?id=eq.${a.id}`, 'PATCH', {monthly_goal: 15}), 'coach sets goal');
  assert.ok((await api(coach.token, 'users?role=eq.athlete')).data.length >= 2);
  const dir = ok(await api(a.token, `rpc/user_directory?id=eq.${b.id}`), 'directory');
  assert.deepEqual(Object.keys(dir[0]).sort(), ['display_name', 'id', 'role', 'username']);
});

test('programs, templates, assignments and coach notes', async () => {
  const {coach, a, b} = P;
  for (const [t, asg] of [['programs', 'program_assignments'], ['wod_programs', 'wod_program_assignments']]) {
    const p = ok(await api(coach.token, t, 'POST', {name: 'P', created_by: coach.id}), `${t} create`)[0];
    denied(await api(a.token, `${t}?id=eq.${p.id}`), `${t} unassigned`);
    ok(await api(coach.token, asg, 'POST', {user_id: a.id, program_id: p.id}), `${asg} assign`);
    ok(await api(a.token, `${t}?id=eq.${p.id}`), `${t} assigned`);
    denied(await api(b.token, `${t}?id=eq.${p.id}`), `${t} other athlete`);
    denied(await api(a.token, `${t}?id=eq.${p.id}`, 'PATCH', {name: 'x'}), `${t} athlete edits coach's`);
    denied(await api(a.token, t, 'POST', {name: 'x', created_by: a.id, is_preset: true}), `${t} fake preset`);
    ok(await api(a.token, t, 'POST', {name: 'mine', created_by: a.id, is_preset: false}), `${t} own`);
  }
  for (const [t, row] of [['workout_assignments', {date: '2026-12-01', workout_name: 'w'}], ['cf_wod_assignments', {date: '2026-12-01', wod_name: 'w'}]]) {
    const w = ok(await api(coach.token, t, 'POST', {...row, assigned_by: coach.id, assigned_to: a.id}), t)[0];
    ok(await api(a.token, `${t}?id=eq.${w.id}`), `${t} read`);
    denied(await api(b.token, `${t}?id=eq.${w.id}`), `${t} other`);
    denied(await api(a.token, t, 'POST', {...row, assigned_by: a.id, assigned_to: b.id}), `${t} athlete assigns`);
  }
  const n = ok(await api(coach.token, 'workout_coach_notes', 'POST', {coach_id: coach.id, athlete_id: a.id, date: '2026-12-01', note: 'n'}), 'note')[0];
  ok(await api(a.token, `workout_coach_notes?id=eq.${n.id}`), 'note read');
  denied(await api(b.token, `workout_coach_notes?id=eq.${n.id}`), 'note other');
  denied(await api(a.token, `workout_coach_notes?id=eq.${n.id}`, 'PATCH', {note: 'x'}), 'note edit');
  const t = ok(await api(a.token, 'workout_templates', 'POST', {name: 't', created_by: a.id}), 'template')[0];
  denied(await api(b.token, `workout_templates?id=eq.${t.id}`), 'template other');
  const e = ok(await api(coach.token, 'exercises', 'POST', {name: 'ex' + run, created_by: coach.id}), 'exercise')[0];
  ok(await api(a.token, `exercises?id=eq.${e.id}`), 'exercise read');
  denied(await api(a.token, `exercises?id=eq.${e.id}`, 'DELETE'), 'exercise delete');
  const w = ok(await api(a.token, 'cf_wods', 'POST', {name: 'w', user_id: a.id}), 'wod')[0];
  denied(await api(b.token, `cf_wods?id=eq.${w.id}`), 'private wod');
  ok(await api(a.token, `cf_wods?id=eq.${w.id}`, 'PATCH', {is_public: true}), 'publish');
  ok(await api(b.token, `cf_wods?id=eq.${w.id}`), 'public wod');
  denied(await api(b.token, `cf_wods?id=eq.${w.id}`, 'DELETE'), 'delete public wod');
});

test('messages stay between the two people in them', async () => {
  const {coach, a, b} = P;
  const c = ok(await api(a.token, 'conversations', 'POST', {type: 'dm', created_by: a.id}), 'start')[0];
  ok(await api(a.token, 'conversation_participants', 'POST', [{conversation_id: c.id, user_id: a.id}, {conversation_id: c.id, user_id: coach.id}]), 'join');
  const m = ok(await api(a.token, 'messages', 'POST', {conversation_id: c.id, sender_id: a.id, body: 'hi'}), 'send')[0];
  ok(await api(coach.token, `messages?id=eq.${m.id}`), 'coach reads');
  denied(await api(b.token, `messages?id=eq.${m.id}`), 'outsider reads');
  denied(await api(b.token, 'messages', 'POST', {conversation_id: c.id, sender_id: b.id, body: 'x'}), 'outsider sends');
  denied(await api(b.token, 'conversation_participants', 'POST', {conversation_id: c.id, user_id: b.id}), 'outsider joins');
  denied(await api(a.token, 'messages', 'POST', {conversation_id: c.id, sender_id: coach.id, body: 'x'}), 'impersonation');
  denied(await api(coach.token, `messages?id=eq.${m.id}`, 'PATCH', {body: 'edited'}), 'rewriting');
  ok(await api(coach.token, `messages?id=eq.${m.id}`, 'PATCH', {read_at: new Date().toISOString()}), 'mark read');
  const c2 = ok(await api(a.token, 'conversations', 'POST', {type: 'dm', created_by: a.id}), 'start 2')[0];
  denied(await api(a.token, 'conversation_participants', 'POST', [{conversation_id: c2.id, user_id: a.id}, {conversation_id: c2.id, user_id: b.id}]), 'athlete to athlete');
  const push = (token) => fetch(`${API_URL}/functions/v1/send-push`, {method: 'POST', headers: {'content-type': 'application/json', authorization: `Bearer ${token}`}, body: JSON.stringify({conversationId: c.id, senderId: a.id, body: 'x'})}).then(r => r.status);
  assert.deepEqual(await Promise.all([push(ANON_KEY), push(b.token), push(a.token)]), [401, 403, 200]);
});

test('push devices can move between accounts but not be read', async () => {
  const {a, b} = P, args = {p_endpoint: 'https://push.example.test/' + run, p_p256dh: 'k', p_auth: 's', p_user_agent: 'u'};
  assert.equal((await api(a.token, 'rpc/claim_push_subscription', 'POST', args)).status, 204);
  denied(await api(b.token, 'push_subscriptions?select=*'), 'read');
  assert.equal((await api(b.token, 'rpc/claim_push_subscription', 'POST', args)).status, 204);
  denied(await api(a.token, 'push_subscriptions?select=*'), 'moved');
  assert.ok((await api(null, 'rpc/claim_push_subscription', 'POST', args)).status >= 400);
});

test('group WODs, shared scores and the TV board', async () => {
  const {coach, a, b} = P;
  const s = ok(await api(coach.token, 'cf_group_sessions', 'POST', {host_id: coach.id, wod_name: 'W', format: 'Partner', wod_snapshot: {}, participant_ids: [coach.id, a.id], joined_ids: [coach.id]}), 'host')[0];
  denied(await api(b.token, `cf_group_sessions?id=eq.${s.id}`), 'outsider');
  denied(await api(a.token, 'cf_group_sessions', 'POST', {host_id: a.id, wod_name: 'W', format: 'Partner', wod_snapshot: {}, participant_ids: [a.id, b.id], joined_ids: [a.id, b.id]}), 'signing others up');
  const score = {wod_name: 'W', score: '1', session_id: s.id};
  denied(await api(coach.token.length && a.token, 'cf_scores', 'POST', {...score, user_id: coach.id}), 'score before joining');
  ok(await api(a.token, `cf_group_sessions?id=eq.${s.id}`, 'PATCH', {joined_ids: [coach.id, a.id]}), 'join');
  denied(await api(a.token, `cf_group_sessions?id=eq.${s.id}`, 'PATCH', {host_id: a.id}), 'take over');
  assert.equal(ok(await api(a.token, 'cf_scores', 'POST', [{...score, user_id: a.id}, {...score, user_id: coach.id}]), 'shared score').length, 2);
  denied(await api(a.token, 'cf_scores', 'POST', {...score, user_id: b.id}), 'score for outsider');
  const live = {user_id: a.id, state: {wodName: 'W'}, session_id: s.id, updated_at: new Date().toISOString()};
  ok(await api(a.token, 'cf_live_session?on_conflict=user_id', 'POST', live), 'live');
  denied(await api(b.token, 'cf_live_session', 'POST', {...live, user_id: coach.id}), 'live as other');
  const tv = await api(null, 'rpc/tv_solo', 'POST', {p_username: a.name});
  assert.deepEqual([tv.data.found, tv.data.state.wodName, Object.keys(tv.data).length], [true, 'W', 3]);
  assert.equal((await api(null, 'rpc/tv_solo', 'POST', {p_username: 'nobody'})).data.found, false);
  const g = (await api(null, 'rpc/tv_group', 'POST', {p_session: s.id})).data;
  assert.equal(g.rows.length, 1); assert.equal(Object.keys(g.names).length, 2);
  sql(`update cf_group_sessions set created_at=now()-interval '7 hours' where id=${s.id}`);
  assert.equal((await api(null, 'rpc/tv_group', 'POST', {p_session: s.id})).data, null);
});

test('signup needs an unused, unexpired invite, and only the coach can make one', async () => {
  const {coach, a} = P, n = 'inv' + run, go = (invite, name = n) => acct('signup', {username: name, email: `${name}@example.test`, password: PW, invite});
  for (const t of [null, a.token]) {
    denied(await api(t, 'invites', 'POST', {note: 'x'}), 'invite by non-coach');
    denied(await api(t, 'invites'), 'reading invites');
  }
  denied(await api(coach.token, 'invites', 'POST', {note: 'x', code: 'EASY'}), 'choosing the code');
  const mk = async () => ok(await api(coach.token, 'invites', 'POST', {note: 'x'}), 'coach invite')[0].code;
  const code = await mk();
  assert.match(code, /^[0-9A-HJKMNP-TV-Z]{8}$/);
  denied(await api(a.token, 'invites'), 'reading an invite that exists');
  for (const bad of [undefined, '', 'NOPE1234', {neq: 'x'}, '%', ['x']]) assert.equal((await go(bad)).status, 403);
  assert.equal((await go(code, a.name)).status, 409); // name taken: the invite must survive
  const race = await Promise.all([go(` ${code.slice(0, 4).toLowerCase()}-${code.slice(4)} `), go(code, n + 'b')]);
  assert.deepEqual(race.map(r => r.status).sort(), [200, 403]);
  assert.equal((await go(code, n + 'c')).status, 403);
  assert.equal(sql(`select used_by is not null from invites where code='${code}'`), 't');
  const old = await mk(); sql(`update invites set expires_at=now()-interval '1 second' where code='${old}'`);
  assert.equal((await go(old, n + 'd')).status, 403);
  const gone = await mk(); await api(coach.token, `invites?code=eq.${gone}`, 'DELETE');
  assert.equal((await go(gone, n + 'e')).status, 403);
});

test('accounts: signup, login, reset, changes', async () => {
  const invite = ok(await api(P.coach.token, 'invites', 'POST', {note: null}), 'invite')[0].code;
  const name = 'new' + run, email = `${name}@example.test`;
  assert.equal((await acct('signup', {username: name, email, password: 'short'})).status, 400);
  assert.equal((await acct('signup', {username: '<b>x', email, password: PW})).status, 400);
  const s = await acct('signup', {username: name, email, password: PW, role: 'admin', invite});
  assert.equal(s.status, 200);
  assert.equal((await api(s.access_token, 'users?select=role')).data[0].role, 'athlete');
  for (const identifier of [name, email, name.toUpperCase()]) assert.equal((await acct('login', {identifier, password: PW})).status, 200);
  for (const password of ['wrong', createHash('sha256').update(PW).digest('hex')]) assert.equal((await acct('login', {identifier: name, password})).status, 401);
  assert.equal((await acct('login', {identifier: `x,role.eq.admin`, password: PW})).status, 401);

  await acct('request-reset', {identifier: email});
  const token = mailFor(email).at(-1);
  assert.equal(sql(`select count(*) from password_resets where token_hash='${token}'`), '0', 'plain token never stored');
  assert.equal((await acct('check-reset', {token})).valid, true);
  const both = await Promise.all([1, 2].map(() => acct('confirm-reset', {token, password: PW + 'x'})));
  assert.deepEqual(both.map(r => r.status).sort(), [200, 400], 'works exactly once');
  const old = await fetch(`${API_URL}/auth/v1/token?grant_type=refresh_token`, {method: 'POST', headers: {apikey: ANON_KEY, 'content-type': 'application/json'}, body: JSON.stringify({refresh_token: s.refresh_token})});
  assert.equal(old.status, 400, 'reset signs other devices out');
  assert.equal((await acct('login', {identifier: name, password: PW})).status, 401);

  const cur = both.find(r => r.status === 200);
  assert.equal((await acct('change-password', {current_password: 'nope', new_password: PW}, cur.access_token)).status, 403);
  assert.equal((await acct('change-password', {current_password: PW + 'x', new_password: PW})).status, 401);
  const c2 = await acct('change-password', {current_password: PW + 'x', new_password: PW}, cur.access_token);
  assert.equal(c2.status, 200);
  assert.equal((await acct('change-email', {current_password: PW, email: P.a.email}, c2.access_token)).status, 409);
  assert.equal((await acct('change-email', {current_password: PW, email: 'n' + email}, c2.access_token)).status, 200);
  assert.equal((await acct('login', {identifier: 'n' + email, password: PW})).status, 200);
  const unknown = await acct('request-reset', {identifier: 'nobody' + run});
  assert.deepEqual(unknown, {status: 200, ok: true});
});

test('guessing passwords gets locked out', async () => {
  let last; for (let i = 0; i < 52; i++) { last = await acct('login', {identifier: 'victim' + run, password: 'x'}); if (last.status === 429) break; }
  assert.equal(last.status, 429);
});
