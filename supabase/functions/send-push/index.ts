// Alloy — send-push Edge Function
// Called by sendPush() in index.html. Sends a Web Push to everyone else in a conversation or group
// WOD, or a test to the caller's own phone, and cleans up dead subscriptions (404/410).
// The sender comes from the login token, never from the request, and must be in the conversation
// or be the WOD's host. Refusals are logged, so "it never arrived" can be traced.

import { createClient } from "npm:@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

webpush.setVapidDetails(
  Deno.env.get("VAPID_SUBJECT") || "mailto:noreply@alloyfitapp.com",
  Deno.env.get("VAPID_PUBLIC_KEY")!, Deno.env.get("VAPID_PRIVATE_KEY")!,
);
const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false, autoRefreshToken: false },
});

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    const { data: auth, error: authErr } = await supabase.auth.getUser(token);
    if (authErr || !auth.user) return json({ error: "Not signed in" }, 401);
    const senderId = auth.user.id;

    const ask = await req.json();
    const { data: me } = await supabase.from("users").select("username, display_name").eq("id", senderId).maybeSingle();
    const name = me?.display_name || me?.username || "Someone";
    let recipients: string[] = [];
    let note: { title: string; body: string; url: string; tag?: string };
    let ttl = 24 * 60 * 60;

    if (ask.test) {
      recipients = [senderId];
      note = { title: "Alloy notifications work ✓", body: "This is how messages and WOD invites will look.", url: "/" };
      ttl = 60;
    } else if (ask.groupSessionId) {
      const { data: s, error } = await supabase.from("cf_group_sessions")
        .select("id, host_id, wod_name, format, participant_ids, status").eq("id", ask.groupSessionId).maybeSingle();
      if (error) throw error;
      if (!s || s.host_id !== senderId || s.status !== "pending") return json({ error: "Not your invite" }, 403);
      recipients = s.participant_ids;
      note = { title: `${name} invited you to a WOD`, body: `${s.wod_name} (${s.format}). Tap to join.`.slice(0, 140), url: "/?open=wod", tag: `wod-${s.id}` };
      ttl = 30 * 60; // no use once the workout is over
    } else {
      if (!ask.conversationId) return json({ error: "conversationId is required" }, 400);
      const { data: people, error } = await supabase
        .from("conversation_participants").select("user_id").eq("conversation_id", ask.conversationId);
      if (error) throw error;
      recipients = (people || []).map((p: { user_id: string }) => p.user_id);
      if (!recipients.includes(senderId)) return json({ error: "Not in this conversation" }, 403);
      note = { title: `New message from ${name}`, body: String(ask.body || "").slice(0, 140), url: "/?open=messages" };
    }
    if (!ask.test) recipients = recipients.filter((id) => id !== senderId);
    if (!recipients.length) return json({ sent: 0, attempted: 0, failed: [] });

    let find = supabase.from("push_subscriptions").select("*").in("user_id", recipients);
    if (ask.test && ask.endpoint) find = find.eq("endpoint", String(ask.endpoint));
    const { data: subs, error: sErr } = await find;
    if (sErr) throw sErr;

    let sent = 0;
    const failed: { code: number }[] = [];
    await Promise.all((subs || []).map(async (sub: { id: string; endpoint: string; p256dh: string; auth: string }) => {
      try {
        // High urgency: otherwise Android can hold it until the phone is next picked up
        await webpush.sendNotification({ endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
          JSON.stringify(note), { TTL: ttl, urgency: "high", timeout: 10000 });
        sent++;
      } catch (err) {
        const e = err as { statusCode?: number; body?: string; message?: string };
        const code = e.statusCode || 0;
        failed.push({ code });
        console.error("push refused", new URL(sub.endpoint).host, code, String(e.body || e.message).slice(0, 200));
        if (code === 404 || code === 410) await supabase.from("push_subscriptions").delete().eq("id", sub.id);
      }
    }));
    return json({ sent, attempted: (subs || []).length, failed, ...(ask.test ? { publicKey: Deno.env.get("VAPID_PUBLIC_KEY") } : {}) });
  } catch (err) {
    console.error(err);
    return json({ error: "Could not send notification" }, 500);
  }
});
