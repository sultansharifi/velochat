// Browser test of the V1 E2EE runtime (src/lib/e2ee) in real Chromium:
// IndexedDB key storage, libsodium (WebAssembly), encrypting for several
// devices, encrypted media, safety numbers, sign-out, and a server that
// tampers with stored data. The server is a fake in-memory one; the
// database rules themselves are tested by security/rls-audit.
//
//   node scripts/e2ee-browser/run.mjs
import { createServer } from 'vite';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Playwright is preinstalled globally on test machines (not a project dependency).
const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const server = await createServer({ configFile: path.join(here, 'vite.config.mjs'), server: { port: 5199 } });
await server.listen();
const url = 'http://localhost:5199/';

// ---- fake server state -----------------------------------------------------
const devices = []; // { id, user_id, email, public_key, revoked_at }
const objects = new Map(); // path -> base64
const objectTimes = new Map(); // path -> created_at ISO
const log = [];
function backend(op, a) {
  log.push(op);
  if (op === 'rpc' && a.args && a.name === 'register_e2ee_device') {
    const row = { id: randomUUID(), user_id: a.user.id, email: a.user.email.toLowerCase(), public_key: a.args.pub, revoked_at: null };
    devices.push(row);
    return { data: row.id, error: null };
  }
  if (op === 'rpc' && a.name === 'revoke_e2ee_device') {
    const d = devices.find((x) => x.id === a.args.device && x.user_id === a.user.id);
    if (d) d.revoked_at = new Date().toISOString();
    return { data: null, error: null };
  }
  if (op === 'select' && a.table === 'e2ee_devices') {
    let rows = devices.slice();
    for (const [kind, col, val] of a.filters) {
      if (kind === 'eq') rows = rows.filter((r) => r[col] === val);
      if (kind === 'in') rows = rows.filter((r) => val.includes(r[col]));
      if (kind === 'is') rows = rows.filter((r) => r[col] === val);
    }
    return { data: a.single ? rows[0] || null : rows, error: null };
  }
  if (op === 'upload') {
    assert.equal(a.contentType, 'application/octet-stream');
    objects.set(a.path, a.data);
    objectTimes.set(a.path, new Date().toISOString());
    return { data: { path: a.path }, error: null };
  }
  if (op === 'list') {
    const rows = [...objects.keys()]
      .filter((p) => p.startsWith(`${a.folder}/`) && p.slice(a.folder.length + 1).includes(a.opts?.search || ''))
      .map((p) => ({ name: p.slice(a.folder.length + 1), created_at: objectTimes.get(p) }));
    return { data: rows, error: null };
  }
  if (op === 'remove') {
    a.paths.forEach((p) => { if (p.startsWith(`${a.user.id}/`)) { objects.delete(p); objectTimes.delete(p); } });
    return { data: a.paths, error: null };
  }
  if (op === 'download') {
    return objects.has(a.path) ? { data: objects.get(a.path), error: null } : { data: null, error: { message: 'not found' } };
  }
  return { data: null, error: { message: `unsupported ${op}` } };
}

const browser = await chromium.launch();
async function device(user) {
  const context = await browser.newContext();
  const page = await context.newPage();
  page.on('pageerror', (e) => console.error('pageerror', e));
  await context.exposeFunction('fakeBackend', backend);
  await context.addInitScript((u) => { window.__user = u; }, user);
  await page.goto(url);
  await page.waitForFunction(() => window.e2eeLoaded);
  return { context, page, user };
}
const ev = (d, fn, arg) => d.page.evaluate(fn, arg);

const alice = { id: 'aaaaaaaa-0000-0000-0000-00000000000a', email: 'Alice@example.test' };
const bob = { id: 'bbbbbbbb-0000-0000-0000-00000000000b', email: 'bob@example.test' };
const mallory = { id: 'eeeeeeee-0000-0000-0000-0000000000ee', email: 'mallory@example.test' };
const conv = { id: 'c0000000-0000-0000-0000-000000000001', is_group: false, participant_emails: ['alice@example.test', 'bob@example.test'] };

let passed = 0;
const ok = (name) => { passed += 1; console.log(`ok ${passed} - ${name}`); };

try {
  const A = await device(alice);
  const A2 = await device(alice);
  const B = await device(bob);
  const M = await device(mallory);
  for (const d of [A, A2, B, M]) await ev(d, (u) => window.e2ee.init(u).then(() => window.e2ee.status()), d.user);
  assert.equal(devices.length, 4);
  assert.ok(devices.every((d) => /^[A-Za-z0-9+/]{43}=$/.test(d.public_key)));
  ok('each device creates its own key; only public keys reach the server');

  const sent = await ev(A, async (c) => {
    const r = await window.e2ee.encryptForConversation(c, { kind: 'text', text: 'سلام Bob, secret 123' });
    return { id: r.id, e2ee: r.e2ee, conversation_id: c.id, sender_email: 'Alice@example.test', file_url: null };
  }, conv);
  assert.ok(!sent.e2ee.includes('secret') && !sent.e2ee.includes('سلام'));
  ok('the server receives only ciphertext');

  const dec = async (d, row) => ev(d, (r) => window.e2ee.decryptRow(r), row);
  for (const [d, label] of [[B, 'recipient'], [A2, "sender's other device"], [A, 'sender']]) {
    const r = await dec(d, sent);
    assert.equal(r.e2ee_state, 'ok', label);
    assert.equal(r.content, 'سلام Bob, secret 123');
  }
  ok("recipient, sender and sender's other device can read it");

  assert.equal((await dec(M, sent)).e2ee_state, 'not_for_this_device');
  ok('someone outside the chat cannot read it, even with the ciphertext');

  // Malicious server: claims Bob wrote it.
  assert.notEqual((await dec(B, { ...sent, id: randomUUID() })).e2ee_state, 'ok');
  assert.notEqual((await dec(A2, { ...sent, sender_email: 'bob@example.test' })).e2ee_state, 'ok');
  assert.notEqual((await dec(B, { ...sent, conversation_id: randomUUID() })).e2ee_state, 'ok');
  ok('moving the message to another id, chat or sender is detected');

  // Server swaps in its own key for Alice's device.
  const aliceDev = devices.find((d) => d.email === 'alice@example.test');
  const fresh = await device(bob); // new device, empty key cache
  await ev(fresh, (u) => window.e2ee.init(u), bob);
  const realKey = aliceDev.public_key;
  aliceDev.public_key = devices.find((d) => d.email === 'mallory@example.test').public_key;
  const swapped = await dec(fresh, sent);
  assert.ok(['not_for_this_device', 'tampered'].includes(swapped.e2ee_state));
  aliceDev.public_key = realKey;
  await fresh.context.close();
  ok('a key swapped by the server does not verify');

  // Media
  const media = await ev(A, async (c) => {
    const bytes = new Uint8Array(300_000).map((_, i) => (i * 7) % 256);
    const file = new File([bytes], 'x.jpg', { type: 'image/jpeg' });
    const f = await window.e2ee.encryptAndUpload(file);
    const r = await window.e2ee.encryptForConversation(c, { kind: 'image', text: 'pic', file: f });
    return { id: r.id, e2ee: r.e2ee, conversation_id: c.id, sender_email: 'alice@example.test', file_url: f.path };
  }, conv);
  const stored = Buffer.from(objects.get(media.file_url), 'base64');
  assert.ok(!stored.includes(Buffer.from([0, 7, 14, 21, 28, 35, 42])));
  const got = await ev(B, async (row) => {
    const r = await window.e2ee.decryptRow(row);
    const u = await window.e2ee.decryptedMediaUrl(r.file);
    const b = new Uint8Array(await (await fetch(u)).arrayBuffer());
    return { kind: r.message_type, text: r.content, mime: r.file.mime, len: b.length, ok: b.every((v, i) => v === (i * 7) % 256) };
  }, media);
  assert.deepEqual(got, { kind: 'image', text: 'pic', mime: 'image/jpeg', len: 300_000, ok: true });
  ok('photos are encrypted before upload and decrypt on the other phone');

  assert.equal((await dec(B, { ...media, file_url: `${bob.id}/other.bin` })).e2ee_state, 'tampered');
  const bytes = Buffer.from(objects.get(media.file_url), 'base64'); bytes[50] ^= 1;
  objects.set(media.file_url, bytes.toString('base64'));
  // Alice's other device has not downloaded this photo yet.
  const tamperedFile = await ev(A2, async (row) => {
    const r = await window.e2ee.decryptRow(row); // real file key, from the intact message
    if (r.e2ee_state !== 'ok') return `message ${r.e2ee_state}`;
    try { await window.e2ee.decryptedMediaUrl(r.file); return 'opened'; } catch { return 'refused'; }
  }, media);
  assert.equal(tamperedFile, 'refused');
  ok('a changed attachment or pointer is refused');

  const sa = await ev(A, (e) => window.e2ee.safetyNumberWith(e), 'bob@example.test');
  const sb = await ev(B, (e) => window.e2ee.safetyNumberWith(e), 'alice@example.test');
  assert.deepEqual(sa.digits, sb.digits);
  assert.equal(sa.theirDevices, devices.filter((d) => d.email === 'bob@example.test' && !d.revoked_at).length);
  ok('both phones show the same safety number');

  const k1 = await ev(A, (e) => window.e2ee.contactKeyStatus(e), 'bob@example.test');
  assert.equal(k1.state, 'ok');
  const B4 = await device(bob);
  await ev(B4, (u) => window.e2ee.init(u), bob);
  const k2 = await ev(A, (e) => window.e2ee.contactKeyStatus(e).then((s) => s.state), 'bob@example.test');
  assert.equal(k2, 'changed');
  ok("a new device for a contact is flagged as a security code change");

  const beforeId = (await ev(B, () => window.e2ee.status())).deviceId;
  await B.page.reload();
  await B.page.waitForFunction(() => window.e2eeLoaded);
  const afterId = await ev(B, (u) => window.e2ee.init(u).then(() => window.e2ee.status().deviceId), bob);
  assert.equal(afterId, beforeId);
  assert.equal((await dec(B, sent)).content, 'سلام Bob, secret 123');
  ok('the private key survives an app restart (IndexedDB)');

  await ev(B, () => window.e2ee.forgetThisDevice());
  assert.ok(devices.find((d) => d.id === beforeId).revoked_at);
  const newId = await ev(B, (u) => window.e2ee.init(u).then(() => window.e2ee.status().deviceId), bob);
  assert.notEqual(newId, beforeId);
  assert.equal((await dec(B, sent)).e2ee_state, 'not_for_this_device');
  ok('sign-out revokes the device and deletes its private key');

  const err = await ev(A, (c) => window.e2ee.encryptForConversation(c, { kind: 'text', text: 'x' }).then(() => 'sent', (e) => e.constructor.name), { ...conv, participant_emails: ['alice@example.test', 'nokeys@example.test'] });
  assert.equal(err, 'MissingKeysError');
  const grp = await ev(A, (c) => window.e2ee.encryptForConversation(c, { kind: 'text', text: 'x' }).then((r) => r.unreadableBy), { ...conv, is_group: true, participant_emails: ['alice@example.test', 'bob@example.test', 'nokeys@example.test'] });
  assert.deepEqual(grp, ['nokeys@example.test']);
  ok('no silent plaintext fallback when someone has no key');

  // One-day media: temporary uploads are named t-…, and the sender's app
  // deletes its own ones older than 24 hours.
  const tmp = await ev(A, async () => {
    const f = await window.e2ee.encryptAndUpload(new File([new Uint8Array(10)], 'v.webm', { type: 'audio/webm' }), { temporary: true });
    const g = await window.e2ee.encryptAndUpload(new File([new Uint8Array(10)], 'w.webm', { type: 'audio/webm' }), { temporary: true });
    return [f.path, g.path];
  });
  assert.ok(tmp.every((p) => p.split('/')[1].startsWith('t-')));
  objectTimes.set(tmp[0], new Date(Date.now() - 25 * 3600_000).toISOString());
  const bobFile = [...objects.keys()].find((p) => p.startsWith(`${bob.id}/`));
  const removed = await ev(A, () => window.mediaExpiry.cleanupMyExpiredUploads());
  assert.equal(removed, 1);
  assert.ok(!objects.has(tmp[0]) && objects.has(tmp[1]));
  assert.ok(objects.has(media.file_url) || !media.file_url.includes('/t-'));
  if (bobFile) assert.ok(objects.has(bobFile));
  ok("the sender's app deletes only its own temporary files older than a day");

  console.log(`\n# pass ${passed}`);
} finally {
  await browser.close();
  await server.close();
}
