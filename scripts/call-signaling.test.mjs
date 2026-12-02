// Unit tests for end-to-end encrypted call signalling (src/lib/e2ee/callEnvelope.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { ready, generateDeviceKeyPair, E2EEError } from '../src/lib/e2ee/envelope.js';
import { sealDescription, openDescription, dtlsFingerprints, callCode } from '../src/lib/e2ee/callEnvelope.js';

await ready();

const dev = (id, email) => ({ id, email, ...generateDeviceKeyPair() });
const pub = (d) => ({ id: d.id, email: d.email, publicKey: d.publicKey });
const alice = dev('a1', 'alice@example.com');
const bob = dev('b1', 'bob@example.com');
const bob2 = dev('b2', 'bob@example.com');
const mallory = dev('m1', 'mallory@example.com');

const FP_A = 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99';
const FP_B = '11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF';
const FP_M = '99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA';
const sdp = (fp) => `v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 ${fp}\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n`;
const offer = { type: 'offer', sdp: sdp(FP_A) };
const answer = { type: 'answer', sdp: sdp(FP_B) };

const sealOffer = (over = {}) => sealDescription({
  signalId: 'call-1', role: 'offer', description: offer,
  senderEmail: 'alice@example.com', senderDevice: alice, recipients: [pub(bob), pub(bob2)], ...over,
});
const openOffer = (sealed, over = {}) => openDescription({
  signalId: 'call-1', role: 'offer', sealed,
  senderEmail: 'alice@example.com', myDevice: bob, senderDeviceRecord: pub(alice), ...over,
});
const code = (fn) => { try { fn(); } catch (e) { assert.ok(e instanceof E2EEError, String(e)); return e.code; } return 'ok'; };

test('the callee\'s devices open the caller\'s offer', () => {
  const sealed = sealOffer();
  assert.deepEqual(openOffer(sealed), offer);
  assert.deepEqual(openOffer(sealed, { myDevice: bob2 }), offer);
});

test('the server sees no SDP and no DTLS fingerprint', () => {
  const sealed = sealOffer();
  assert.ok(!sealed.includes('fingerprint'));
  assert.ok(!sealed.includes('AA:BB:CC'));
  assert.ok(!sealed.includes('v=0'));
});

test('a server-swapped offer (its own key, its own fingerprint) is refused', () => {
  const forged = sealDescription({
    signalId: 'call-1', role: 'offer', description: { type: 'offer', sdp: sdp(FP_M) },
    senderEmail: 'mallory@example.com', senderDevice: mallory, recipients: [pub(bob)],
  });
  // Claims to be from Alice, but Alice's key did not make it.
  assert.equal(code(() => openOffer(forged, { senderDeviceRecord: { ...pub(mallory), id: 'm1', email: 'alice@example.com' } })), 'tampered');
  // Mallory's real record does not belong to Alice.
  assert.equal(code(() => openOffer(forged, { senderDeviceRecord: pub(mallory) })), 'unknown_sender_device');
});

test('an offer replayed into another call or as an answer is refused', () => {
  const sealed = sealOffer();
  assert.equal(code(() => openOffer(sealed, { signalId: 'call-2' })), 'tampered');
  assert.equal(code(() => openOffer(sealed, { role: 'answer' })), 'tampered');
});

test('a changed byte in the ciphertext is refused', () => {
  const env = JSON.parse(sealOffer());
  const c = Buffer.from(env.c, 'base64');
  c[5] ^= 1;
  env.c = c.toString('base64');
  assert.equal(code(() => openOffer(JSON.stringify(env))), 'tampered');
});

test('an offer from a revoked device is refused', () => {
  assert.equal(code(() => openOffer(sealOffer(), { senderDeviceRecord: { ...pub(alice), revoked: true } })), 'unknown_sender_device');
});

test('a device that was not a recipient cannot open it', () => {
  assert.equal(code(() => openOffer(sealOffer(), { myDevice: mallory })), 'not_for_this_device');
});

test('the answer travels back to the caller', () => {
  const sealed = sealDescription({
    signalId: 'call-1', role: 'answer', description: answer,
    senderEmail: 'bob@example.com', senderDevice: bob, recipients: [pub(alice)],
  });
  assert.deepEqual(openDescription({
    signalId: 'call-1', role: 'answer', sealed,
    senderEmail: 'bob@example.com', myDevice: alice, senderDeviceRecord: pub(bob),
  }), answer);
});

test('sealing refuses a description whose type does not match the role', () => {
  assert.throws(() => sealOffer({ description: answer }));
});

test('call code: same on both phones, different with someone in the middle', () => {
  const a = callCode(sdp(FP_A), sdp(FP_B));
  const b = callCode(sdp(FP_B), sdp(FP_A));
  assert.match(a, /^\d{4} \d{4} \d{4}$/);
  assert.equal(a, b);
  // A man in the middle terminates DTLS separately with each side.
  assert.notEqual(callCode(sdp(FP_A), sdp(FP_M)), callCode(sdp(FP_B), sdp(FP_M)));
  assert.equal(callCode('v=0', sdp(FP_B)), null);
  assert.deepEqual(dtlsFingerprints(sdp(FP_A.toLowerCase())), [`sha-256 ${FP_A}`]);
});
