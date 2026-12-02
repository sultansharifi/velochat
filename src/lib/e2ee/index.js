// V1 end-to-end encryption runtime: this device's keys, the public key
// directory, sending and decrypting messages, and encrypted attachments.
//
// The private key is created on this device and kept only in this browser's
// / app's IndexedDB. Supabase stores public keys and ciphertext only.

import { supabase } from '@/lib/supabase';
import * as env from './envelope';
import * as callEnv from './callEnvelope';

/** @param {Uint8Array} bytes @returns {BlobPart} */
const asBlobPart = (bytes) => /** @type {BlobPart} */ (/** @type {unknown} */ (bytes));

export const ENCRYPTED_PREVIEW = 'Encrypted message';
const DB_NAME = 'velochat-e2ee';
const DB_VERSION = 1;

// ---------------------------------------------------------------------------
// IndexedDB (device key + contacts' key sets we have already seen)
// ---------------------------------------------------------------------------
let dbPromise = null;
function openDb() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('devices')) db.createObjectStore('devices');
        if (!db.objectStoreNames.contains('seen')) db.createObjectStore('seen');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => { dbPromise = null; reject(req.error); };
    });
  }
  return dbPromise;
}

async function idb(store, mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, mode);
    const req = fn(tx.objectStore(store));
    tx.oncomplete = () => resolve(req?.result);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}
const idbGet = (store, key) => idb(store, 'readonly', (s) => s.get(key));
const idbPut = (store, key, value) => idb(store, 'readwrite', (s) => s.put(value, key));
const idbDel = (store, key) => idb(store, 'readwrite', (s) => s.delete(key));

function withLock(name, fn) {
  if (typeof navigator !== 'undefined' && navigator.locks?.request) {
    return navigator.locks.request(name, fn);
  }
  return fn();
}

// ---------------------------------------------------------------------------
// This device
// ---------------------------------------------------------------------------
/** @type {{ userId: string, email: string, device: { id: string, publicKey: string, secretKey: string } } | null} */
let current = null;
let initPromise = null;
let initUserId = null;
let initError = null;
const statusListeners = new Set();

function notify() {
  statusListeners.forEach((cb) => { try { cb(status()); } catch { /* ignore */ } });
}

export function status() {
  if (current) return { state: 'ready', deviceId: current.device.id };
  if (initError) return { state: 'error', error: initError };
  return { state: initPromise ? 'starting' : 'off' };
}

export function onStatus(cb) {
  statusListeners.add(cb);
  return () => statusListeners.delete(cb);
}

async function registerNewDevice(user) {
  const kp = env.generateDeviceKeyPair();
  const { data: id, error } = await supabase.rpc('register_e2ee_device', { pub: kp.publicKey });
  if (error) throw error;
  const device = { id, publicKey: kp.publicKey, secretKey: kp.secretKey, createdAt: new Date().toISOString() };
  await idbPut('devices', user.id, device);
  return device;
}

async function setUp(user) {
  await env.ready();
  return withLock(`velochat-e2ee-${user.id}`, async () => {
    let device = await idbGet('devices', user.id);
    if (device) {
      const { data, error } = await supabase
        .from('e2ee_devices').select('id, revoked_at').eq('id', device.id).maybeSingle();
      // Offline: keep using the local key. Gone or revoked: start a new one.
      if (!error && (!data || data.revoked_at)) {
        await idbDel('devices', user.id);
        device = null;
      }
    }
    if (!device) device = await registerNewDevice(user);
    return device;
  });
}

/** Called once the signed-in user is known. Safe to call repeatedly. */
export function init(user) {
  if (!user?.id) return Promise.resolve(null);
  if (current?.userId === user.id) return Promise.resolve(current);
  if (initPromise && initUserId === user.id) return initPromise;
  current = null;
  initError = null;
  const p = setUp(user)
    .then((device) => {
      current = { userId: user.id, email: String(user.email).toLowerCase(), device };
      notify();
      return current;
    })
    .catch((err) => {
      console.error('[e2ee] setup failed', err);
      initError = err?.message || String(err);
      initPromise = null;
      notify();
      throw err;
    });
  initUserId = user.id;
  initPromise = p;
  notify();
  return p;
}

async function ready() {
  if (current) return current;
  if (initPromise) return initPromise;
  // Not started yet (e.g. a page that loads before AuthContext): start now.
  const { data } = await supabase.auth.getUser();
  if (!data?.user) throw new Error('Not signed in');
  return init(data.user);
}

/** Sign-out: revoke this device on the server and delete its private key. */
export async function forgetThisDevice() {
  const me = current;
  current = null;
  initPromise = null;
  decrypted.clear();
  notify();
  if (!me) return;
  try { await supabase.rpc('revoke_e2ee_device', { device: me.device.id }); } catch { /* offline */ }
  try { await idbDel('devices', me.userId); } catch { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Public key directory
// ---------------------------------------------------------------------------
/** @type {Map<string, { id: string, email: string, publicKey: string, revoked: boolean }>} */
const deviceById = new Map();

function remember(rows) {
  (rows || []).forEach((r) => {
    if (!env.isValidPublicKey(r.public_key)) return;
    deviceById.set(r.id, { id: r.id, email: String(r.email).toLowerCase(), publicKey: r.public_key, revoked: !!r.revoked_at });
  });
}

/** Active devices of these people, grouped by email. */
export async function activeDevices(emails) {
  const list = [...new Set((emails || []).map((e) => String(e).trim().toLowerCase()).filter(Boolean))];
  if (!list.length) return new Map();
  const { data, error } = await supabase
    .from('e2ee_devices').select('id, email, public_key, revoked_at')
    .in('email', list).is('revoked_at', null);
  if (error) throw error;
  remember(data);
  const byEmail = new Map(list.map((e) => [e, []]));
  (data || []).forEach((r) => {
    const d = deviceById.get(r.id);
    if (d) byEmail.get(d.email)?.push(d);
  });
  return byEmail;
}

async function loadSenderDevices(ids) {
  const missing = [...new Set(ids)].filter((id) => id && !deviceById.has(id));
  if (!missing.length) return;
  const { data, error } = await supabase
    .from('e2ee_devices').select('id, email, public_key, revoked_at').in('id', missing);
  if (!error) remember(data);
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------
export class MissingKeysError extends Error {
  constructor(emails) {
    super('Some people have not opened the updated app yet');
    this.emails = emails;
  }
}

/**
 * Encrypt a message for everyone in the chat (and my other devices).
 * @returns {Promise<{ id: string, e2ee: string, unreadableBy: string[] }>}
 */
export async function encryptForConversation(conversation, payload) {
  const me = await ready();
  const members = conversation?.participant_emails || [];
  const byEmail = await activeDevices([...members, me.email]);
  const unreadableBy = [...byEmail.entries()]
    .filter(([email, devs]) => email !== me.email && devs.length === 0)
    .map(([email]) => email);
  if (!conversation.is_group && unreadableBy.length) throw new MissingKeysError(unreadableBy);
  const recipients = [...byEmail.values()].flat();
  if (!recipients.some((d) => d.id === me.device.id)) {
    recipients.push({ id: me.device.id, email: me.email, publicKey: me.device.publicKey });
  }
  const id = crypto.randomUUID();
  const e2ee = env.encryptMessage({
    payload: { v: 1, ...payload, ts: Date.now() },
    messageId: id,
    conversationId: conversation.id,
    senderEmail: me.email,
    senderDevice: me.device,
    recipients,
  });
  return { id, e2ee, unreadableBy };
}

/**
 * Encrypt a file on this device, upload only the ciphertext.
 * @param {File|Blob} file
 * @param {{ temporary?: boolean }} [opts]  temporary files are deleted after one day (src/lib/mediaExpiry.js)
 */
export async function encryptAndUpload(file, { temporary = false } = {}) {
  await ready();
  const bytes = new Uint8Array(await file.arrayBuffer());
  const { ciphertext, fileKey } = env.encryptFile(bytes);
  const { data: userData } = await supabase.auth.getUser();
  if (!userData?.user) throw new Error('Not authenticated');
  const path = `${userData.user.id}/${temporary ? 't-' : ''}${crypto.randomUUID()}.bin`;
  const { error } = await supabase.storage.from('uploads').upload(path, new Blob([asBlobPart(ciphertext)], { type: 'application/octet-stream' }), {
    cacheControl: '3600',
    upsert: false,
    contentType: 'application/octet-stream',
  });
  if (error) throw error;
  return { path, ...fileKey, mime: file.type || 'application/octet-stream', size: bytes.length };
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------
const PERMANENT = new Set(['not_for_this_device', 'tampered', 'bad_envelope']);
/** @type {Map<string, { sig: string, fields: object }>} message id -> decrypted fields */
const decrypted = new Map();

function fieldsFrom(row, payload) {
  const kind = ['text', 'image', 'video', 'audio'].includes(payload?.kind) ? payload.kind : 'text';
  let file = null;
  if (payload?.file && typeof payload.file === 'object') {
    // The attachment must be the one this row points at.
    if (payload.file.path !== row.file_url) return { e2ee_state: 'tampered', content: '', message_type: 'text', file: null };
    file = payload.file;
  }
  return {
    e2ee_state: 'ok',
    content: typeof payload?.text === 'string' ? payload.text : '',
    message_type: kind,
    file,
    duration: Number.isFinite(payload?.duration) ? payload.duration : undefined,
  };
}

function decryptOne(row, me) {
  if (!row?.e2ee) return { ...row, e2ee_state: 'plain' };
  // Reuse an earlier result only if every authenticated input is unchanged.
  const sig = [row.conversation_id, row.sender_email, row.file_url, row.e2ee].join('\u0000');
  const hit = decrypted.get(row.id);
  if (hit && hit.sig === sig) return { ...row, ...hit.fields };
  let fields;
  try {
    const sd = env.envelopeSenderDevice(row.e2ee);
    const payload = env.decryptMessage({
      envelope: row.e2ee,
      messageId: row.id,
      conversationId: row.conversation_id,
      senderEmail: row.sender_email,
      myDevice: me.device,
      senderDeviceRecord: sd ? deviceById.get(sd) || null : null,
    });
    fields = fieldsFrom(row, payload);
    decrypted.set(row.id, { sig, fields });
  } catch (err) {
    const code = err instanceof env.E2EEError ? err.code : 'bad_envelope';
    fields = { e2ee_state: code, content: '', message_type: 'text', file: null };
    if (PERMANENT.has(code)) decrypted.set(row.id, { sig, fields });
  }
  return { ...row, ...fields };
}

/** Decrypt rows fetched from the messages table. Never throws. */
export async function decryptRows(rows) {
  if (!rows?.length) return rows || [];
  let me;
  try {
    me = await ready();
  } catch {
    return rows.map((r) => (r?.e2ee ? { ...r, content: '', e2ee_state: 'no_device_key' } : { ...r, e2ee_state: 'plain' }));
  }
  await loadSenderDevices(rows.filter((r) => r?.e2ee).map((r) => env.envelopeSenderDevice(r.e2ee)));
  return rows.map((r) => decryptOne(r, me));
}

export async function decryptRow(row) {
  return (await decryptRows([row]))[0];
}

// ---------------------------------------------------------------------------
// Encrypted attachments -> object URLs (small LRU cache)
// ---------------------------------------------------------------------------
const MEDIA_CACHE_MAX = 40;
const mediaCache = new Map();

export function decryptedMediaUrl(file) {
  if (!file?.path) return Promise.reject(new Error('No file'));
  const cached = mediaCache.get(file.path);
  if (cached) {
    mediaCache.delete(file.path);
    mediaCache.set(file.path, cached);
    return cached;
  }
  const p = (async () => {
    await env.ready();
    const { data, error } = await supabase.storage.from('uploads').download(file.path);
    if (error || !data) throw error || new Error('Download failed');
    const plain = env.decryptFile(new Uint8Array(await data.arrayBuffer()), file);
    return URL.createObjectURL(new Blob([asBlobPart(plain)], { type: String(file.mime || 'application/octet-stream') }));
  })();
  p.catch(() => mediaCache.delete(file.path));
  mediaCache.set(file.path, p);
  while (mediaCache.size > MEDIA_CACHE_MAX) {
    const [oldKey, oldUrl] = mediaCache.entries().next().value;
    mediaCache.delete(oldKey);
    oldUrl.then((u) => URL.revokeObjectURL(u)).catch(() => {});
  }
  return p;
}

// ---------------------------------------------------------------------------
// Verifying contacts
// ---------------------------------------------------------------------------
/** Safety number between me and one contact, over all active devices. */
export async function safetyNumberWith(contactEmail) {
  const me = await ready();
  const other = String(contactEmail).trim().toLowerCase();
  const byEmail = await activeDevices([me.email, other]);
  const mine = (byEmail.get(me.email) || []).map((d) => d.publicKey);
  if (!mine.includes(me.device.publicKey)) mine.push(me.device.publicKey);
  const theirs = (byEmail.get(other) || []).map((d) => d.publicKey);
  return {
    digits: env.safetyNumber({ email: me.email, publicKeys: mine }, { email: other, publicKeys: theirs }),
    myDevices: mine.length,
    theirDevices: theirs.length,
  };
}

/**
 * Has this contact's set of keys changed since this device last accepted it?
 * The first time we see a contact we just remember their keys.
 */
export async function contactKeyStatus(contactEmail) {
  const me = await ready();
  const other = String(contactEmail).trim().toLowerCase();
  const byEmail = await activeDevices([other]);
  const keys = (byEmail.get(other) || []).map((d) => d.publicKey);
  if (!keys.length) return { state: 'no_keys' };
  const id = env.keySetId(other, keys);
  const seenKey = `${me.userId}|${other}`;
  const seen = await idbGet('seen', seenKey).catch(() => null);
  const accept = () => idbPut('seen', seenKey, { id, at: new Date().toISOString() }).catch(() => {});
  if (!seen) {
    await accept();
    return { state: 'ok' };
  }
  return seen.id === id ? { state: 'ok' } : { state: 'changed', accept };
}

// ---------------------------------------------------------------------------
// Encrypted call signalling (offer/answer SDP). See ./callEnvelope.js.
// ---------------------------------------------------------------------------
/** Encrypt my offer/answer for the other person's active devices. */
export async function sealCallDescription({ signalId, role, peerEmail, description }) {
  const me = await ready();
  const peer = String(peerEmail).trim().toLowerCase();
  const byEmail = await activeDevices([peer]);
  const recipients = byEmail.get(peer) || [];
  if (!recipients.length) throw new MissingKeysError([peer]);
  return callEnv.sealDescription({
    signalId, role, description: { type: description.type, sdp: description.sdp },
    senderEmail: me.email, senderDevice: me.device, recipients,
  });
}

/** Decrypt the other person's offer/answer; throws if it is not authentic. */
export async function openCallDescription({ signalId, role, peerEmail, sealed }) {
  const me = await ready();
  const sd = env.envelopeSenderDevice(sealed);
  // Always re-read the sender's key: a revoked device must not start a call.
  if (sd) deviceById.delete(sd);
  await loadSenderDevices([sd]);
  return callEnv.openDescription({
    signalId, role, sealed,
    senderEmail: String(peerEmail).trim().toLowerCase(),
    myDevice: me.device,
    senderDeviceRecord: sd ? deviceById.get(sd) || null : null,
  });
}

export { callCode } from './callEnvelope';
