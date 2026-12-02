// Velochat V1: end-to-end encrypted call signalling.
//
// The WebRTC offer/answer (SDP) holds the DTLS certificate fingerprint that
// protects the call's audio and video. If the server could read or change
// it, it could put itself in the middle of a call. So the SDP travels inside
// the same envelope as messages (src/lib/e2ee/envelope.js): encrypted to the
// other person's devices and authenticated as coming from one of the
// caller's/callee's own devices. The server only stores ciphertext.
//
// Pure functions only (no network) so they run in Node tests.

import * as env from './envelope.js';

const ROLES = new Set(['offer', 'answer']);
const CODE_PREFIX = 'velochat/call-code/v1';

const ids = (signalId, role) => ({
  messageId: `call-sdp|${signalId}|${role}`,
  conversationId: `call|${signalId}`,
});

/**
 * Encrypt one session description for the other person's devices.
 * @param {object} p
 * @param {string} p.signalId          call_signals.id
 * @param {'offer'|'answer'} p.role
 * @param {{ type: string, sdp: string }} p.description
 * @param {string} p.senderEmail
 * @param {{ id: string, secretKey: string }} p.senderDevice
 * @param {{ id: string, publicKey: string }[]} p.recipients
 * @returns {string} envelope JSON stored in offer_sdp / answer_sdp
 */
export function sealDescription({ signalId, role, description, senderEmail, senderDevice, recipients }) {
  if (!ROLES.has(role) || description?.type !== role || typeof description.sdp !== 'string') {
    throw new Error('Invalid session description');
  }
  return env.encryptMessage({
    payload: { v: 1, kind: 'call-sdp', role, type: description.type, sdp: description.sdp },
    ...ids(signalId, role),
    senderEmail,
    senderDevice,
    recipients,
  });
}

/**
 * Decrypt and check a session description from the other person.
 * Throws env.E2EEError on anything that is not an authentic description for
 * exactly this call and role (a replayed answer from another call fails).
 */
export function openDescription({ signalId, role, sealed, senderEmail, myDevice, senderDeviceRecord }) {
  if (!ROLES.has(role)) throw new env.E2EEError('bad_envelope');
  if (senderDeviceRecord?.revoked) throw new env.E2EEError('unknown_sender_device');
  const p = env.decryptMessage({
    envelope: sealed,
    ...ids(signalId, role),
    senderEmail,
    myDevice,
    senderDeviceRecord,
  });
  if (!p || p.kind !== 'call-sdp' || p.role !== role || p.type !== role || typeof p.sdp !== 'string') {
    throw new env.E2EEError('tampered');
  }
  return { type: p.type, sdp: p.sdp };
}

/** DTLS certificate fingerprints named in an SDP, normalised. */
export function dtlsFingerprints(sdp) {
  const out = new Set();
  for (const line of String(sdp || '').split(/\r?\n/)) {
    const m = /^a=fingerprint:(\S+)\s+([0-9A-Fa-f:]+)\s*$/.exec(line.trim());
    if (m) out.add(`${m[1].toLowerCase()} ${m[2].toUpperCase()}`);
  }
  return [...out].sort();
}

/**
 * Short code both people can read aloud during a call. It is derived from
 * both sides' DTLS fingerprints, so it is the same on both phones only when
 * nobody sits in the middle of the call. 3 groups of 4 digits.
 * Returns null if either SDP has no fingerprint.
 */
export function callCode(localSdp, remoteSdp) {
  const a = dtlsFingerprints(localSdp);
  const b = dtlsFingerprints(remoteSdp);
  if (!a.length || !b.length) return null;
  const sodium = env.sodiumInstance();
  const [first, second] = [a.join(','), b.join(',')].sort();
  const digest = sodium.crypto_generichash(32, sodium.from_string([CODE_PREFIX, first, second].join('|')), null);
  const groups = [];
  for (let i = 0; i < 3; i += 1) {
    const n = ((digest[i * 4] << 24) >>> 0) + (digest[i * 4 + 1] << 16) + (digest[i * 4 + 2] << 8) + digest[i * 4 + 3];
    groups.push(String(n % 10000).padStart(4, '0'));
  }
  return groups.join(' ');
}
