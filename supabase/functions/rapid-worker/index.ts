// Returns short-lived Cloudflare TURN credentials for WebRTC calls.
// Secrets (set in Supabase dashboard, never in this repo):
//   CF_TURN_KEY_ID, CF_TURN_API_TOKEN
Deno.serve(async (req) => {
  const cors = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "authorization, content-type, apikey, x-client-info",
  };
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });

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
