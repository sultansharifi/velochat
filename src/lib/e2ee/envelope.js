// Velochat V1 end-to-end encryption: message and file envelopes.
//
// Pure functions only (no network, no storage) so they run in Node tests.
// Every primitive comes from libsodium; nothing here is home-made crypto:
//
//   * message body: XChaCha20-Poly1305 (IETF AEAD) under a fresh random
//     32-byte key K per message; the associated data binds the message id,
//     chat id, sender email and sender device id;
//   * key wrap: libsodium crypto_box (X25519 + XSalsa20-Poly1305) from the
//     sender device to each recipient device, carrying K and a BLAKE2b hash
//     of the exact body ciphertext, so a recipient who knows K cannot swap
//     in a different body for the other recipients;
//   * files: XChaCha20-Poly1305 under their own random key, which travels
//     inside the encrypted body.
//
// Limits (documented in docs/security/V1_E2EE.md): no forward secrecy and no
// post-compromise security (long-term device keys, unlike Signal's ratchet);
// metadata (who talks to whom, when, sizes) stays visible to the server.

import sodiumModule from 'libsodium-wrappers';

const sodium = sodiumModule;

export const ENVELOPE_VERSION = 1;
const AD_PREFIX = 'velochat/e2ee/v1';
const FILE_AD = 'velochat/e2ee/file/v1';
const FP_PREFIX = 'velochat/e2ee/fingerprint/v1';
const MAX_ENVELOPE_CHARS = 1_000_000;

export async function ready() {
  await sodium.ready;
  return sodium;
}

/** The libsodium instance (call ready() first). */
export function sodiumInstance() {
  return sodium;
}

const b64 = (bytes) => sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL);
const unb64 = (text) => sodium.from_base64(String(text), sodium.base64_variants.ORIGINAL);
const utf8 = (text) => sodium.from_string(String(text));

export function generateDeviceKeyPair() {
  const kp = sodium.crypto_box_keypair();
  return { publicKey: b64(kp.publicKey), secretKey: b64(kp.privateKey) };
}

export function isValidPublicKey(text) {
  try {
    return unb64(text).length === sodium.crypto_box_PUBLICKEYBYTES;
  } catch {
    return false;
  }
}

function associatedData({ messageId, conversationId, senderEmail, senderDeviceId }) {
  return utf8([
    AD_PREFIX,
    String(messageId),
    String(conversationId),
    String(senderEmail).trim().toLowerCase(),
    String(senderDeviceId),
  ].join('|'));
}

function bodyHash(ad, nonce, ciphertext) {
  const joined = new Uint8Array(ad.length + nonce.length + ciphertext.length);
  joined.set(ad, 0);
  joined.set(nonce, ad.length);
  joined.set(ciphertext, ad.length + nonce.length);
  return sodium.crypto_generichash(32, joined, null);
}

/**
 * Encrypt one message for a set of recipient devices.
 * @param {object} p
 * @param {object} p.payload           JSON-serialisable plaintext
 * @param {string} p.messageId         uuid the row will be inserted with
 * @param {string} p.conversationId
 * @param {string} p.senderEmail
 * @param {{ id: string, secretKey: string }} p.senderDevice
 * @param {{ id: string, publicKey: string }[]} p.recipients  every device that may read it (include the sender's own devices)
 * @returns {string} envelope JSON stored in messages.e2ee
 */
export function encryptMessage({ payload, messageId, conversationId, senderEmail, senderDevice, recipients }) {
  if (!recipients?.length) throw new Error('No recipient devices');
  const ad = associatedData({ messageId, conversationId, senderEmail, senderDeviceId: senderDevice.id });
  const key = sodium.crypto_aead_xchacha20poly1305_ietf_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    utf8(JSON.stringify(payload)), ad, null, nonce, key
  );
  const hash = bodyHash(ad, nonce, ciphertext);
  const secret = unb64(senderDevice.secretKey);
  const wrapped = new Uint8Array(key.length + hash.length);
  wrapped.set(key, 0);
  wrapped.set(hash, key.length);

  const keys = {};
  for (const r of recipients) {
    if (keys[r.id]) continue;
    const wn = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    const box = sodium.crypto_box_easy(wrapped, wn, unb64(r.publicKey), secret);
    const out = new Uint8Array(wn.length + box.length);
    out.set(wn, 0);
    out.set(box, wn.length);
    keys[r.id] = b64(out);
  }
  sodium.memzero(key);
  sodium.memzero(wrapped);
  sodium.memzero(secret);
  return JSON.stringify({ v: ENVELOPE_VERSION, sd: senderDevice.id, n: b64(nonce), c: b64(ciphertext), k: keys });
}

/** Reads the sender device id without decrypting (to look up its key). */
export function envelopeSenderDevice(envelopeText) {
  try {
    const env = JSON.parse(envelopeText);
    return typeof env?.sd === 'string' ? env.sd : null;
  } catch {
    return null;
  }
}

export class E2EEError extends Error {
  /** @param {'not_for_this_device'|'bad_envelope'|'unknown_sender_device'|'tampered'} code */
  constructor(code, message) {
    super(message || code);
    this.code = code;
  }
}

/**
 * Decrypt an envelope addressed to this device.
 * @param {object} p
 * @param {string} p.envelope           messages.e2ee
 * @param {string} p.messageId
 * @param {string} p.conversationId
 * @param {string} p.senderEmail        messages.sender_email (as stored by RLS)
 * @param {{ id: string, secretKey: string }} p.myDevice
 * @param {{ id: string, email: string, publicKey: string } | null} p.senderDeviceRecord  from the key directory
 */
export function decryptMessage({ envelope, messageId, conversationId, senderEmail, myDevice, senderDeviceRecord }) {
  if (typeof envelope !== 'string' || envelope.length > MAX_ENVELOPE_CHARS) {
    throw new E2EEError('bad_envelope');
  }
  let env;
  try {
    env = JSON.parse(envelope);
  } catch {
    throw new E2EEError('bad_envelope');
  }
  if (!env || env.v !== ENVELOPE_VERSION || typeof env.sd !== 'string' || typeof env.n !== 'string'
      || typeof env.c !== 'string' || !env.k || typeof env.k !== 'object') {
    throw new E2EEError('bad_envelope');
  }
  const mine = env.k[myDevice.id];
  if (typeof mine !== 'string') throw new E2EEError('not_for_this_device');
  if (!senderDeviceRecord || senderDeviceRecord.id !== env.sd
      || String(senderDeviceRecord.email).toLowerCase() !== String(senderEmail).trim().toLowerCase()) {
    throw new E2EEError('unknown_sender_device');
  }

  const ad = associatedData({ messageId, conversationId, senderEmail, senderDeviceId: env.sd });
  let nonce; let ciphertext; let wrappedBox;
  try {
    nonce = unb64(env.n);
    ciphertext = unb64(env.c);
    wrappedBox = unb64(mine);
  } catch {
    throw new E2EEError('bad_envelope');
  }
  const nb = sodium.crypto_box_NONCEBYTES;
  if (wrappedBox.length <= nb || nonce.length !== sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) {
    throw new E2EEError('bad_envelope');
  }

  const secret = unb64(myDevice.secretKey);
  let wrapped;
  try {
    wrapped = sodium.crypto_box_open_easy(
      wrappedBox.subarray(nb), wrappedBox.subarray(0, nb), unb64(senderDeviceRecord.publicKey), secret
    );
  } catch {
    throw new E2EEError('tampered');
  } finally {
    sodium.memzero(secret);
  }
  if (wrapped.length !== 64) throw new E2EEError('tampered');
  const key = wrapped.subarray(0, 32);
  const expected = wrapped.subarray(32);
  if (!sodium.memcmp(expected, bodyHash(ad, nonce, ciphertext))) throw new E2EEError('tampered');

  let plain;
  try {
    plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, ad, nonce, key);
  } catch {
    throw new E2EEError('tampered');
  } finally {
    sodium.memzero(wrapped);
  }
  try {
    return JSON.parse(sodium.to_string(plain));
  } catch {
    throw new E2EEError('bad_envelope');
  }
}

/** Encrypt a file's bytes. Returns the ciphertext and the secret that goes inside the message. */
export function encryptFile(bytes) {
  const key = sodium.crypto_aead_xchacha20poly1305_ietf_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, utf8(FILE_AD), null, nonce, key);
  return { ciphertext, fileKey: { k: b64(key), n: b64(nonce) } };
}

export function decryptFile(ciphertext, fileKey) {
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, ciphertext, utf8(FILE_AD), unb64(fileKey.n), unb64(fileKey.k)
    );
  } catch {
    throw new E2EEError('tampered');
  }
}

/** Per-user fingerprint over that user's active device keys. */
export function userFingerprint(email, publicKeys) {
  const sorted = [...new Set(publicKeys)].sort();
  return sodium.crypto_generichash(32, utf8([FP_PREFIX, String(email).trim().toLowerCase(), ...sorted].join('|')), null);
}

/**
 * Safety number shared by two users: the same 60 digits on both phones
 * when neither the server nor anyone else swapped a key. 12 groups of 5.
 */
export function safetyNumber(a, b) {
  const [first, second] = [a, b].sort((x, y) => (x.email.toLowerCase() < y.email.toLowerCase() ? -1 : 1));
  const f1 = userFingerprint(first.email, first.publicKeys);
  const f2 = userFingerprint(second.email, second.publicKeys);
  const joined = new Uint8Array(64);
  joined.set(f1, 0);
  joined.set(f2, 32);
  const digest = sodium.crypto_generichash(64, joined, null);
  const groups = [];
  for (let i = 0; i < 12; i += 1) {
    let n = 0;
    for (let j = 0; j < 5; j += 1) n = n * 256 + digest[i * 5 + j];
    groups.push(String(n % 100000).padStart(5, '0'));
  }
  return groups;
}

/** Short hex id of one user's key set, used to notice when it changes. */
export function keySetId(email, publicKeys) {
  return sodium.to_hex(userFingerprint(email, publicKeys));
}
