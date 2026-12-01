// IP privacy for calls.
//
// A direct (peer-to-peer) WebRTC connection tells each side the other's IP
// address through ICE candidates. When a TURN relay is configured we force
// every call through it (iceTransportPolicy "relay"), so the other person
// only ever sees the relay's address, never yours. STUN URLs are dropped in
// that mode because a STUN request reveals your IP to the STUN operator and
// is not needed for relay-only calls.
//
// Without any TURN server, relay-only would make every call fail, so the
// config is returned unchanged (direct connection) and `relayOnly` is false so
// the UI can say that this call may reveal the IP address.

const isTurnUrl = (u) => /^turns?:/i.test(String(u));

export function applyIpPrivacy(config) {
  const servers = Array.isArray(config?.iceServers) ? config.iceServers : [];
  const relays = [];
  for (const s of servers) {
    const urls = [].concat(s?.urls ?? []).filter(isTurnUrl);
    if (urls.length > 0) relays.push({ ...s, urls });
  }
  if (relays.length === 0) {
    return { config: { ...config, iceServers: servers }, relayOnly: false };
  }
  return { config: { iceServers: relays, iceTransportPolicy: 'relay' }, relayOnly: true };
}
