// Alloy — send-push Edge Function
// Triggered by msgTriggerPush() in index.html right after a message is posted. Sends a Web Push
// to everyone else in the conversation, and cleans up dead subscriptions (404/410).
// The sender comes from the login token, never from the request, and must be in the conversation.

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

    const { conversationId, body } = await req.json();
    if (!conversationId) return json({ error: "conversationId is required" }, 400);

    const { data: people, error: pErr } = await supabase
      .from("conversation_participants").select("user_id").eq("conversation_id", conversationId);
    if (pErr) throw pErr;
    const ids = (people || []).map((p: { user_id: string }) => p.user_id);
    if (!ids.includes(senderId)) return json({ error: "Not in this conversation" }, 403);
    const recipients = ids.filter((id: string) => id !== senderId);
    if (!recipients.length) return json({ sent: 0, attempted: 0 });

    const [{ data: subs, error: sErr }, { data: sender }] = await Promise.all([
      supabase.from("push_subscriptions").select("*").in("user_id", recipients),
      supabase.from("users").select("username, display_name").eq("id", senderId).maybeSingle(),
    ]);
    if (sErr) throw sErr;

    const payload = JSON.stringify({
      title: `New message from ${sender?.display_name || sender?.username || "Someone"}`,
      body: String(body || "").slice(0, 140),
      url: "/",
    });
    let sent = 0;
    await Promise.allSettled((subs || []).map(async (sub: { id: string; endpoint: string; p256dh: string; auth: string }) => {
      try {
        await webpush.sendNotification({ endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } }, payload);
        sent++;
      } catch (err) {
        const code = (err as { statusCode?: number })?.statusCode;
        if (code === 404 || code === 410) await supabase.from("push_subscriptions").delete().eq("id", sub.id);
      }
    }));
    return json({ sent, attempted: (subs || []).length });
  } catch (err) {
    console.error(err);
    return json({ error: "Could not send notification" }, 500);
  }
});
