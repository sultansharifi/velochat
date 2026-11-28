// ICE servers for WebRTC calls.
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
