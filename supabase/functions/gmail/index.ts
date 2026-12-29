// Supabase Edge Function "gmail": keeps the business Gmail connected and sends email for admins.
// Needs the secret GOOGLE_CLIENT_SECRET (Supabase → Edge Functions → Secrets).
const SB_URL = Deno.env.get("SUPABASE_URL")!;
const ANON = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
// Newer projects use "secret keys"; older ones a service_role key. Try both and keep the one that works.
function keyCandidates(): string[] {
  const out: string[] = [];
  try { const m = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}"); for (const v of [m.default, ...Object.values(m)]) if (typeof v === "string" && v) out.push(v); } catch { /* none */ }
  const k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"); if (k) out.push(k);
  return [...new Set(out)];
}
const CANDIDATES = keyCandidates();
let SRK = CANDIDATES[0] ?? "";
let keyChecked = false;
async function pickKey() {
  if (keyChecked) return;
  for (const k of CANDIDATES) {
    const h: Record<string, string> = { apikey: k };
    if (k.startsWith("eyJ")) h.Authorization = "Bearer " + k;
    const r = await fetch(`${SB_URL}/rest/v1/gmail_connection?select=id&limit=1`, { headers: h });
    if (r.status !== 401 && r.status !== 403) { SRK = k; keyChecked = true; return; }
  }
  keyChecked = true;
}
const CLIENT_ID = Deno.env.get("GOOGLE_CLIENT_ID") ?? "781630680853-qp36fmo0liiq3qgu5emucetvpisrpjk2.apps.googleusercontent.com";
const CLIENT_SECRET = Deno.env.get("GOOGLE_CLIENT_SECRET") ?? "";
const TOKEN_URL = Deno.env.get("GOOGLE_TOKEN_URL") ?? "https://oauth2.googleapis.com/token";
const GMAIL_URL = Deno.env.get("GOOGLE_GMAIL_URL") ?? "https://gmail.googleapis.com/gmail/v1/users/me/messages/send";
const USERINFO_URL = Deno.env.get("GOOGLE_USERINFO_URL") ?? "https://www.googleapis.com/oauth2/v3/userinfo";
const REVOKE_URL = Deno.env.get("GOOGLE_REVOKE_URL") ?? "https://oauth2.googleapis.com/revoke";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const reply = (o: unknown) => new Response(JSON.stringify(o), { headers: { ...cors, "Content-Type": "application/json" } });
const svcHeaders = (): Record<string, string> => {
  const h: Record<string, string> = { apikey: SRK, "Content-Type": "application/json" };
  if (SRK.startsWith("eyJ")) h.Authorization = "Bearer " + SRK;
  return h;
};

// Checks the signed-in person is an admin, using their own login (the same way the app reads their profile).
async function adminCheck(req: Request): Promise<string> {
  const auth = req.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return "not signed in";
  const keys = [req.headers.get("apikey") ?? "", ANON].filter(Boolean);
  let user: { id?: string } | null = null, lastStatus = 0, usedKey = "";
  for (const k of keys) {
    const u = await fetch(`${SB_URL}/auth/v1/user`, { headers: { Authorization: auth, apikey: k } });
    lastStatus = u.status;
    if (u.ok) { user = await u.json(); usedKey = k; break; }
  }
  if (!user?.id) return `login check failed (${lastStatus})`;
  const p = await fetch(`${SB_URL}/rest/v1/profiles?id=eq.${encodeURIComponent(user.id)}&select=role`, { headers: { Authorization: auth, apikey: usedKey } });
  if (!p.ok) return `profile check failed (${p.status})`;
  const rows = await p.json();
  const role = rows?.[0]?.role;
  return role === "admin" ? "" : `this login's role is "${role ?? "none"}"`;
}
async function getConn(): Promise<{ email: string; refresh_token: string } | null> {
  const r = await fetch(`${SB_URL}/rest/v1/gmail_connection?id=eq.1&select=email,refresh_token`, { headers: svcHeaders() });
  if (!r.ok) {
    const t = await r.text();
    if (r.status === 404) throw new Error("Database table gmail_connection is missing. Run the SQL update first.");
    throw new Error(`The server can't read the gmail_connection table (${r.status}). In the SQL Editor run: grant select, insert, update, delete on public.gmail_connection to service_role;  Details: ${t.slice(0, 150)}`);
  }
  const rows = await r.json();
  return rows[0] ?? null;
}
async function saveConn(email: string, refresh_token: string, scope: string) {
  const r = await fetch(`${SB_URL}/rest/v1/gmail_connection?on_conflict=id`, {
    method: "POST",
    headers: { ...svcHeaders(), Prefer: "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify({ id: 1, email, refresh_token, scope, updated_at: new Date().toISOString() }),
  });
  if (!r.ok) throw new Error("Could not save the connection: " + (await r.text()));
}
async function deleteConn() {
  await fetch(`${SB_URL}/rest/v1/gmail_connection?id=eq.1`, { method: "DELETE", headers: svcHeaders() });
}
async function tokenCall(params: Record<string, string>) {
  const r = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, ...params }),
  });
  return await r.json();
}

let cached: { token: string; exp: number; rt: string } | null = null;
async function accessToken(rt: string): Promise<string> {
  if (cached && cached.rt === rt && cached.exp > Date.now() + 60_000) return cached.token;
  const t = await tokenCall({ grant_type: "refresh_token", refresh_token: rt });
  if (!t.access_token) {
    if (t.error === "invalid_grant") { await deleteConn(); throw new Error("RECONNECT"); }
    throw new Error("Google: " + (t.error_description ?? t.error ?? "could not refresh the connection"));
  }
  cached = { token: t.access_token, exp: Date.now() + (Number(t.expires_in) || 3600) * 1000, rt };
  return t.access_token;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    if (!CLIENT_SECRET) return reply({ ok: false, error: "setup", message: "GOOGLE_CLIENT_SECRET is not set in Supabase Edge Function secrets." });
    if (!CANDIDATES.length) return reply({ ok: false, error: "setup", message: "The function cannot find the Supabase secret key." });
    const why = await adminCheck(req);
    if (why) return reply({ ok: false, error: "forbidden", message: "Only the admin can use the connected Gmail (" + why + ")." });
    await pickKey();
    const body = await req.json().catch(() => ({}));
    const action = body.action;

    if (action === "status") {
      const c = await getConn();
      return reply({ ok: true, connected: !!c, email: c?.email ?? "" });
    }
    if (action === "connect") {
      if (!body.code) return reply({ ok: false, message: "Missing code from Google." });
      const t = await tokenCall({ grant_type: "authorization_code", code: String(body.code), redirect_uri: "postmessage" });
      if (!t.access_token) return reply({ ok: false, message: "Google: " + (t.error_description ?? t.error ?? "connection failed") });
      const scope = String(t.scope ?? "");
      if (!scope.includes("gmail.send")) return reply({ ok: false, error: "scope", message: "Google did not give permission to send email." });
      let rt = t.refresh_token as string | undefined;
      const old = await getConn();
      if (!rt && old) rt = old.refresh_token;
      if (!rt) return reply({ ok: false, error: "norefresh", message: "Google did not give a lasting connection. Remove the app's access at myaccount.google.com/connections, then connect again." });
      const ui = await fetch(USERINFO_URL, { headers: { Authorization: "Bearer " + t.access_token } }).then((r) => r.json()).catch(() => ({}));
      await saveConn(String(ui.email ?? ""), rt, scope);
      cached = null;
      return reply({ ok: true, connected: true, email: ui.email ?? "" });
    }
    if (action === "send") {
      const c = await getConn();
      if (!c) return reply({ ok: false, error: "notconnected", message: "Gmail is not connected. Connect it in Settings." });
      if (typeof body.raw !== "string" || body.raw.length > 30_000_000) return reply({ ok: false, message: "Email is missing or too large." });
      let tok: string;
      try { tok = await accessToken(c.refresh_token); } catch (e) {
        if ((e as Error).message === "RECONNECT") return reply({ ok: false, error: "notconnected", message: "Google ended the Gmail connection. Click Connect Gmail in Settings to reconnect." });
        throw e;
      }
      const r = await fetch(GMAIL_URL, { method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" }, body: JSON.stringify({ raw: body.raw }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) return reply({ ok: false, message: "Gmail refused the email: " + (j?.error?.message ?? r.status) });
      return reply({ ok: true, id: j.id });
    }
    if (action === "disconnect") {
      const c = await getConn();
      if (c) await fetch(`${REVOKE_URL}?token=${encodeURIComponent(c.refresh_token)}`, { method: "POST" }).catch(() => {});
      await deleteConn(); cached = null;
      return reply({ ok: true, connected: false });
    }
    return reply({ ok: false, message: "Unknown action." });
  } catch (e) {
    return reply({ ok: false, message: (e as Error).message ?? String(e) });
  }
});
