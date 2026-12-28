// Alloy — account Edge Function
// Everything about accounts that a browser can't be trusted to do itself: signing in by
// username, signing up, resetting a password, and changing an email or password.
// Deployed with verify_jwt off, because most of these run before anyone is signed in; the
// actions that need a signed-in user check the token themselves (see requireUser).

import { createClient } from "npm:@supabase/supabase-js@2";

const URL_ = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const RESEND_API_KEY = Deno.env.get("RESEND_API_KEY") || "";
const RESEND_URL = Deno.env.get("RESEND_URL") || "https://api.resend.com/emails";
const FROM = Deno.env.get("RESET_FROM_EMAIL") || "Alloy <noreply@alloyfitapp.com>";
const APP_URL = Deno.env.get("APP_URL") || "https://alloy-3xs.pages.dev";
const MIN_PASSWORD = 8;

const noSession = { auth: { persistSession: false, autoRefreshToken: false } };
const admin = createClient(URL_, SERVICE_KEY, noSession);

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};
class Fail extends Error {
  constructor(message: string, public status = 400) { super(message); }
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const clean = (v: unknown) => (typeof v === "string" ? v.trim().toLowerCase() : "");
const isEmail = (v: string) => v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
const sha256 = async (s: string) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))))
    .map((b) => b.toString(16).padStart(2, "0")).join("");

function checkPassword(p: unknown): string {
  if (typeof p !== "string" || p.length < MIN_PASSWORD) throw new Fail(`Password must be at least ${MIN_PASSWORD} characters`);
  if (new TextEncoder().encode(p).length > 72) throw new Fail("Password is too long");
  return p;
}

async function limited(key: string, max: number, seconds: number): Promise<boolean> {
  const { data, error } = await admin.rpc("hit_rate_limit", { p_key: key, p_max: max, p_window_seconds: seconds });
  if (error) throw error; // fail closed
  return data === true;
}
async function limit(key: string, max: number, seconds: number) {
  if (await limited(key, max, seconds)) throw new Fail("Too many attempts — wait a few minutes and try again", 429);
}

type Row = { id: string; username: string; email: string | null };
// Looked up with separate .eq() calls: building an .or() string from user input would let
// someone add their own filters to it.
async function findUser(identifier: string): Promise<Row | null> {
  for (const col of ["username", "email"]) {
    const { data, error } = await admin.from("users").select("id, username, email").eq(col, identifier).maybeSingle();
    if (error) throw error;
    if (data) return data as Row;
  }
  return null;
}

async function signIn(email: string, password: string) {
  const { data, error } = await createClient(URL_, ANON_KEY, noSession).auth.signInWithPassword({ email, password });
  if (error) {
    if (error.status === 400) return null;
    throw error;
  }
  const s = data.session!;
  return { access_token: s.access_token, refresh_token: s.refresh_token, expires_at: s.expires_at, user_id: s.user.id };
}

async function requireUser(req: Request) {
  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const { data, error } = await admin.auth.getUser(token);
  if (error || !data.user) throw new Fail("Please sign in again", 401);
  return { id: data.user.id, email: data.user.email!, token };
}

async function login(b: Record<string, unknown>, ip: string) {
  const identifier = clean(b.identifier);
  const password = typeof b.password === "string" ? b.password : "";
  if (!identifier || !password) throw new Fail("Enter username and password");
  await limit(`login:${identifier}:${ip}`, 10, 900);
  await limit(`login:${identifier}`, 50, 900);
  await limit(`login-ip:${ip}`, 60, 900);
  const user = await findUser(identifier);
  const session = user?.email ? await signIn(user.email, password) : null;
  if (!session) throw new Fail("Incorrect username or password", 401);
  return session;
}

// People type codes by hand, so forgive case, spaces, dashes and look-alike characters.
const inviteCode = (v: unknown) =>
  (typeof v === "string" ? v : "").toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");

async function signup(b: Record<string, unknown>, ip: string) {
  const username = clean(b.username);
  const email = clean(b.email);
  if (!/^[a-z0-9][a-z0-9._ -]{1,29}$/.test(username)) throw new Fail("Username must be 2–30 letters, numbers, dots, dashes or underscores");
  if (!isEmail(email)) throw new Fail("Enter a valid email address");
  const password = checkPassword(b.password);
  const code = inviteCode(b.invite);
  if (!code) throw new Fail("You need an invite code from your coach to sign up", 403);
  await limit(`signup-ip:${ip}`, 20, 3600);
  // Claim the invite in one step so it can't be used twice at the same moment. Checked before the
  // username and email, so nobody without an invite can find out which ones exist.
  const now = new Date().toISOString();
  const { data: invite, error: invErr } = await admin.from("invites").update({ used_at: now })
    .eq("code", code).is("used_at", null).gt("expires_at", now).select("code").maybeSingle();
  if (invErr) throw invErr;
  if (!invite) throw new Fail("That invite code isn't valid or has already been used. Ask your coach for a new one.", 403);
  try {
    const id = await createAccount(username, email, password);
    const { error } = await admin.from("invites").update({ used_by: id }).eq("code", code);
    if (error) console.error("invite used_by not recorded", error);
  } catch (e) {
    await admin.from("invites").update({ used_at: null }).eq("code", code); // let them try again
    throw e;
  }
  return await signIn(email, password);
}

async function createAccount(username: string, email: string, password: string): Promise<string> {
  for (const [col, val, msg] of [["username", username, "That username is already taken"], ["email", email, "That email is already registered"]]) {
    const { data, error } = await admin.from("users").select("id").eq(col, val).maybeSingle();
    if (error) throw error;
    if (data) throw new Fail(msg, 409);
  }
  const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
  if (error) {
    if (error.code === "email_exists") throw new Fail("That email is already registered", 409);
    throw error;
  }
  const { error: insErr } = await admin.from("users").insert({ id: data.user.id, username, email, role: "athlete" });
  if (insErr) {
    await admin.auth.admin.deleteUser(data.user.id); // don't leave a login with no profile behind
    if (insErr.code === "23505") throw new Fail("That username or email is already taken", 409);
    throw insErr;
  }
  return data.user.id;
}

async function requestReset(b: Record<string, unknown>, ip: string) {
  const identifier = clean(b.identifier);
  await limit(`reset-ip:${ip}`, 10, 3600);
  const user = identifier ? await findUser(identifier) : null;
  // Always the same answer, so this can't be used to find out who has an account.
  if (!user?.email || await limited(`reset:${user.id}`, 4, 3600)) return { ok: true };
  const token = crypto.randomUUID() + crypto.randomUUID();
  const { error } = await admin.from("password_resets").insert({
    user_id: user.id, token_hash: await sha256(token), expires_at: new Date(Date.now() + 3600_000).toISOString(),
  });
  if (error) throw error;
  const link = `${APP_URL}/?reset=${token}`;
  const res = await fetch(RESEND_URL, {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: FROM, to: user.email, subject: "Reset your Alloy password",
      html: `<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px">
<h2 style="color:#39d353">Alloy</h2><p>Hi ${escapeHtml(user.username)},</p>
<p>Use the button below to set a new password for your Alloy account. The link works once and expires in 1 hour.</p>
<p style="margin:24px 0"><a href="${link}" style="background:#39d353;color:#0d0d0d;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:bold">Set New Password</a></p>
<p style="color:#888;font-size:13px">If you didn't ask for this, you can ignore this email — your password won't change.</p></div>`,
    }),
  });
  if (!res.ok) console.error("reset email failed", res.status, await res.text());
  return { ok: true };
}

const goodReset = (tokenHash: string) =>
  admin.from("password_resets").select("id, user_id").eq("token_hash", tokenHash)
    .is("used_at", null).gt("expires_at", new Date().toISOString()).maybeSingle();

async function checkReset(b: Record<string, unknown>, ip: string) {
  await limit(`reset-check:${ip}`, 30, 3600);
  const { data, error } = await goodReset(await sha256(String(b.token || "")));
  if (error) throw error;
  return { valid: !!data };
}

async function confirmReset(b: Record<string, unknown>, ip: string) {
  await limit(`reset-check:${ip}`, 30, 3600);
  const password = checkPassword(b.password);
  const now = new Date().toISOString();
  // Claim the token in one step so it can't be used twice at the same moment.
  const { data: claimed, error } = await admin.from("password_resets").update({ used_at: now })
    .eq("token_hash", await sha256(String(b.token || ""))).is("used_at", null).gt("expires_at", now)
    .select("id, user_id").maybeSingle();
  if (error) throw error;
  if (!claimed) throw new Fail("This reset link is no longer valid — request a new one.");
  try {
    const { data: user, error: uErr } = await admin.from("users").select("id, email").eq("id", claimed.user_id).single();
    if (uErr) throw uErr;
    const { data: existing } = await admin.auth.admin.getUserById(user.id);
    // Accounts from before the switch get their login here, keeping the same id (and so all their data).
    const { error: pErr } = existing?.user
      ? await admin.auth.admin.updateUserById(user.id, { password })
      : await admin.auth.admin.createUser({ id: user.id, email: user.email, password, email_confirm: true });
    if (pErr) throw pErr;
    await admin.from("password_resets").update({ used_at: now }).eq("user_id", user.id).is("used_at", null);
    const session = await signIn(user.email, password);
    if (session) await admin.auth.admin.signOut(session.access_token, "others");
    return session;
  } catch (e) {
    await admin.from("password_resets").update({ used_at: null }).eq("id", claimed.id); // let them retry
    throw e;
  }
}

async function reauth(req: Request, password: unknown) {
  const me = await requireUser(req);
  await limit(`reauth:${me.id}`, 10, 900);
  const session = typeof password === "string" ? await signIn(me.email, password) : null;
  if (!session) throw new Fail("Current password is incorrect", 403);
  return { me, session };
}

async function changePassword(req: Request, b: Record<string, unknown>) {
  const next = checkPassword(b.new_password);
  const { me } = await reauth(req, b.current_password);
  const { error } = await admin.auth.admin.updateUserById(me.id, { password: next });
  if (error) throw error;
  const session = await signIn(me.email, next);
  if (session) await admin.auth.admin.signOut(session.access_token, "others");
  return session;
}

async function changeEmail(req: Request, b: Record<string, unknown>) {
  const email = clean(b.email);
  if (!isEmail(email)) throw new Fail("Enter a valid email address");
  const { me, session } = await reauth(req, b.current_password);
  const { data: taken, error } = await admin.from("users").select("id").eq("email", email).neq("id", me.id).maybeSingle();
  if (error) throw error;
  if (taken) throw new Fail("That email is already on another account", 409);
  const { error: aErr } = await admin.auth.admin.updateUserById(me.id, { email, email_confirm: true });
  if (aErr) throw aErr.code === "email_exists" ? new Fail("That email is already on another account", 409) : aErr;
  const { error: uErr } = await admin.from("users").update({ email }).eq("id", me.id);
  if (uErr) {
    await admin.auth.admin.updateUserById(me.id, { email: me.email, email_confirm: true });
    throw uErr;
  }
  return session;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const b = await req.json().catch(() => { throw new Fail("Bad request"); });
    const ip = (req.headers.get("x-forwarded-for") || "unknown").split(",")[0].trim();
    switch (b?.action) {
      case "login": return json(await login(b, ip));
      case "signup": return json(await signup(b, ip));
      case "request-reset": return json(await requestReset(b, ip));
      case "check-reset": return json(await checkReset(b, ip));
      case "confirm-reset": return json(await confirmReset(b, ip));
      case "change-password": return json(await changePassword(req, b));
      case "change-email": return json(await changeEmail(req, b));
      default: throw new Fail("Unknown action");
    }
  } catch (e) {
    if (e instanceof Fail) return json({ error: e.message }, e.status);
    console.error(e);
    return json({ error: "Something went wrong — try again" }, 500);
  }
});
