// Unit tests for the V1 end-to-end encryption envelopes (src/lib/e2ee/envelope.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ready, generateDeviceKeyPair, encryptMessage, decryptMessage, encryptFile, decryptFile,
  safetyNumber, keySetId, isValidPublicKey, envelopeSenderDevice, E2EEError,
} from '../src/lib/e2ee/envelope.js';

await ready();

const dev = (id, email) => ({ id, email, ...generateDeviceKeyPair() });
const alice = dev('a1', 'alice@example.com');
const alice2 = dev('a2', 'alice@example.com');
const bob = dev('b1', 'bob@example.com');
const carol = dev('c1', 'carol@example.com');
const pub = (d) => ({ id: d.id, email: d.email, publicKey: d.publicKey });

const ctx = { messageId: 'm-1', conversationId: 'conv-1', senderEmail: 'Alice@Example.com' };
const payload = { t: 'text', text: 'salaam 👋 سلام', ts: 1 };

function send(extra = {}) {
  return encryptMessage({ payload, ...ctx, senderDevice: alice, recipients: [pub(alice), pub(alice2), pub(bob)], ...extra });
}
function open(envelope, me, over = {}) {
  return decryptMessage({ envelope, ...ctx, myDevice: me, senderDeviceRecord: pub(alice), ...over });
}
const code = (fn) => { try { fn(); } catch (e) { assert.ok(e instanceof E2EEError, String(e)); return e.code; } return 'ok'; };

test('every recipient device, including the sender\'s other device, decrypts', () => {
  const env = send();
  assert.deepEqual(open(env, bob), payload);
  assert.deepEqual(open(env, alice2), payload);
  assert.deepEqual(open(env, alice), payload);
});

test('server sees no plaintext in the envelope', () => {
  const env = send();
  assert.ok(!env.includes('salaam'));
  assert.ok(!env.includes(Buffer.from('salaam').toString('base64')));
  assert.equal(envelopeSenderDevice(env), 'a1');
});

test('a device that was not a recipient cannot read it', () => {
  assert.equal(code(() => open(send(), carol)), 'not_for_this_device');
});

test('copying the envelope to another message, chat or sender fails', () => {
  const env = send();
  assert.equal(code(() => open(env, bob, { messageId: 'm-2' })), 'tampered');
  assert.equal(code(() => open(env, bob, { conversationId: 'conv-2' })), 'tampered');
  assert.equal(code(() => open(env, bob, { senderEmail: 'carol@example.com', senderDeviceRecord: { ...pub(alice), email: 'carol@example.com' } })), 'tampered');
});

test('the sender device must belong to the sender', () => {
  assert.equal(code(() => open(send(), bob, { senderDeviceRecord: { ...pub(alice), email: 'mallory@example.com' } })), 'unknown_sender_device');
  assert.equal(code(() => open(send(), bob, { senderDeviceRecord: null })), 'unknown_sender_device');
});

test('a key substituted by the server (wrong sender key) is rejected', () => {
  const mallory = dev('a1', 'alice@example.com');
  assert.equal(code(() => open(send(), bob, { senderDeviceRecord: pub(mallory) })), 'tampered');
});

test('a recipient who knows K cannot swap the body for other recipients', () => {
  // Bob re-encrypts a new body; Alice2's wrap still carries the original body hash.
  const env = JSON.parse(send());
  const forged = JSON.parse(encryptMessage({ payload: { t: 'text', text: 'forged' }, ...ctx, senderDevice: alice, recipients: [pub(bob)] }));
  env.n = forged.n; env.c = forged.c;
  assert.equal(code(() => open(JSON.stringify(env), alice2)), 'tampered');
});

test('flipping one ciphertext byte is detected', () => {
  const env = JSON.parse(send());
  const c = Buffer.from(env.c, 'base64'); c[3] ^= 1; env.c = c.toString('base64');
  assert.equal(code(() => open(JSON.stringify(env), bob)), 'tampered');
});

test('garbage envelopes are rejected cleanly', () => {
  for (const bad of ['', 'x', '{}', '{"v":2}', 'null', JSON.stringify({ v: 1, sd: 'a1', n: 'AA', c: 'AA', k: { b1: 'AA' } })]) {
    assert.notEqual(code(() => open(bad, bob)), 'ok', bad);
  }
});

test('files round-trip and detect tampering', () => {
  const bytes = new Uint8Array(100_000).map((_, i) => i % 251);
  const { ciphertext, fileKey } = encryptFile(bytes);
  assert.deepEqual(decryptFile(ciphertext, fileKey), bytes);
  ciphertext[10] ^= 1;
  assert.equal(code(() => decryptFile(ciphertext, fileKey)), 'tampered');
});

test('safety numbers match on both sides and change with any key', () => {
  const a = { email: 'alice@example.com', publicKeys: [alice.publicKey, alice2.publicKey] };
  const b = { email: 'bob@example.com', publicKeys: [bob.publicKey] };
  const n1 = safetyNumber(a, b);
  assert.deepEqual(n1, safetyNumber(b, { ...a, publicKeys: [alice2.publicKey, alice.publicKey] }));
  assert.equal(n1.length, 12);
  n1.forEach((g) => assert.match(g, /^\d{5}$/));
  assert.notDeepEqual(n1, safetyNumber(a, { ...b, publicKeys: [carol.publicKey] }));
  assert.notEqual(keySetId(a.email, a.publicKeys), keySetId(a.email, [alice.publicKey]));
});

test('public key validation', () => {
  assert.ok(isValidPublicKey(alice.publicKey));
  assert.ok(!isValidPublicKey('abc'));
  assert.ok(!isValidPublicKey(''));
});
