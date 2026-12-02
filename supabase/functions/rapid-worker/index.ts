// Returns short-lived Cloudflare TURN credentials for WebRTC calls.
// Only signed-in VeloChat users get credentials, so nobody else can use
// (and bill) the TURN relay.
// Secrets (set in Supabase dashboard, never in this repo):
//   CF_TURN_KEY_ID, CF_TURN_API_TOKEN
// SUPABASE_URL and SUPABASE_ANON_KEY are provided by Supabase automatically.
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, content-type, apikey, x-client-info",
};

function json(body: unknown, status: number) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });

  // Check that the caller is a signed-in user (not just the public anon key).
  const auth = req.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return json({ error: "not signed in" }, 401);
  const userRes = await fetch(`${Deno.env.get("SUPABASE_URL")}/auth/v1/user`, {
    headers: { Authorization: auth, apikey: Deno.env.get("SUPABASE_ANON_KEY") ?? "" },
  });
  if (!userRes.ok) return json({ error: "not signed in" }, 401);
  const user = await userRes.json();
  if (!user?.id) return json({ error: "not signed in" }, 401);

  const res = await fetch(
    `https://rtc.live.cloudflare.com/v1/turn/keys/${Deno.env.get("CF_TURN_KEY_ID")}/credentials/generate-ice-servers`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${Deno.env.get("CF_TURN_API_TOKEN")}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttl: 86400 }),
    }
  );
  const data = await res.text();
  return new Response(data, {
    status: res.status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
});
