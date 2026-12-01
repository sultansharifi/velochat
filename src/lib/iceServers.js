import { supabase } from '@/lib/supabase';
import { applyIpPrivacy } from '@/lib/icePolicy';

// ICE servers for WebRTC calls.
// Primary source: short-lived Cloudflare TURN credentials issued by the
// Supabase Edge Function below (its secrets hold the Cloudflare API token).
// Fallback: VITE_ICE_SERVERS, then public STUN.
// TURN credentials must never be committed to the repository. Provide them at
// build time through VITE_ICE_SERVERS as a JSON array, for example:
//   VITE_ICE_SERVERS='[{"urls":"turn:turn.example.org:443","username":"u","credential":"p"}]'
// Prefer short-lived credentials issued per session by a server. Without the
// variable, only public STUN is used (calls behind strict NATs may fail).
const DEFAULT_ICE_SERVERS = [{ urls: 'stun:stun.l.google.com:19302' }];

function parseIceServers(raw) {
  if (!raw) return DEFAULT_ICE_SERVERS;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : DEFAULT_ICE_SERVERS;
  } catch {
    // eslint-disable-next-line no-console
    console.error('VITE_ICE_SERVERS is not valid JSON; using STUN only.');
    return DEFAULT_ICE_SERVERS;
  }
}

export const ICE_SERVERS = { iceServers: parseIceServers(import.meta.env.VITE_ICE_SERVERS) };

// Log only how many relay servers are configured (never the credentials) so
// a missing or malformed VITE_ICE_SERVERS secret can be spotted in the console.
const turnCount = ICE_SERVERS.iceServers.filter((s) =>
  [].concat(s.urls || []).some((u) => String(u).startsWith('turn'))
).length;
// eslint-disable-next-line no-console
console.info(`[calls] ICE servers configured: ${ICE_SERVERS.iceServers.length}, with TURN: ${turnCount}`);

// Name of the Supabase Edge Function that returns Cloudflare TURN credentials.
// Change it here only (e.g. when moving to a self-hosted coturn server).
const TURN_FUNCTION = 'rapid-worker';
// Credentials are issued for 24h; reuse them for at most 12h.
const CACHE_MS = 12 * 60 * 60 * 1000;
let cached = null;
let cachedAt = 0;

// Returns the RTCPeerConnection config. When a TURN relay is available the
// call is relay-only, so the other person never learns your IP address.
export async function getIceServers() {
  const raw = await fetchIceServers();
  const { config, relayOnly } = applyIpPrivacy(raw);
  if (!relayOnly) {
    // eslint-disable-next-line no-console
    console.warn('[calls] No TURN relay available: this call connects directly and may reveal IP addresses.');
  }
  return config;
}

async function fetchIceServers() {
  if (cached && Date.now() - cachedAt < CACHE_MS) return cached;
  try {
    const { data, error } = await supabase.functions.invoke(TURN_FUNCTION);
    if (error) throw error;
    const servers = typeof data === 'string' ? JSON.parse(data).iceServers : data?.iceServers;
    if (!Array.isArray(servers) || servers.length === 0) throw new Error('no iceServers in response');
    cached = { iceServers: servers };
    cachedAt = Date.now();
    // eslint-disable-next-line no-console
    console.info(`[calls] Fetched ${servers.length} ICE server entries from ${TURN_FUNCTION}`);
    return cached;
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[calls] Could not fetch TURN credentials; using fallback ICE servers.', e);
    return ICE_SERVERS;
  }
}
