// Real end-to-end call encryption test: three Chromium participants in a
// real LiveKit room. Alice publishes fake camera video with LiveKit E2EE
// using the frame key from Velochat's call key schedule; Bob has the same
// key; Eve got into the room (she holds a valid join token) but has
// another key. Bob must decode Alice's video, Eve must decode nothing.
//
// Usage: LIVEKIT_HTTP=http://127.0.0.1:7880 LIVEKIT_SECRET=... node run.cjs
// (LiveKit started with LIVEKIT_KEYS="vckey: $LIVEKIT_SECRET").
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { chromium } = require('playwright');

const LIVEKIT_HTTP = process.env.LIVEKIT_HTTP || 'http://127.0.0.1:7880';
const SECRET = process.env.LIVEKIT_SECRET;
if (!SECRET) throw new Error('LIVEKIT_SECRET not set');
const KEY_ID = process.env.LIVEKIT_KEY || 'vckey';
const PORT = Number(process.env.WEB_PORT || 18555);

// Same schedule as crates/call-keys (HKDF-SHA256, salt velochat-call-v1).
const hkdf = (root, info) =>
  Buffer.from(crypto.hkdfSync('sha256', root, 'velochat-call-v1', info, 32));
const b64u = (b) => Buffer.from(b).toString('base64url');
const roomName = (join) =>
  b64u(crypto.createHash('sha256').update(Buffer.concat([Buffer.from('velochat-call-room-v1\0'), join])).digest());

// Pin this implementation to the Rust one (crates/call-keys vectors).
{
  const root = crypto.createHash('sha256').update('velochat call-keys test vector').digest();
  const want = {
    join: 'b0d754e47b571bcb0dd5c11bdb76a0e9da6598dda516b38a38a2aff1dd040655',
    frame: '83d0f858e21931714276b3db08f6d101e2983ecb787090077c90c005c22e957a',
  };
  for (const [info, hex] of Object.entries(want)) {
    if (hkdf(root, info).toString('hex') !== hex) throw new Error(`HKDF ${info} differs from Rust`);
  }
}

// Same claims as crates/server/src/call_rooms.rs.
function token(room) {
  const identity = b64u(crypto.randomBytes(16));
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: KEY_ID, sub: identity, nbf: now - 30, exp: now + 120, jti: identity,
    video: { room, roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true },
  };
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'HS256' }));
  const body = b64u(JSON.stringify(claims));
  const sig = b64u(crypto.createHmac('sha256', SECRET).update(`${head}.${body}`).digest());
  return `${head}.${body}.${sig}`;
}

const files = {
  '/': ['page.html', 'text/html'],
  '/livekit-client.umd.js': ['node_modules/livekit-client/dist/livekit-client.umd.js', 'text/javascript'],
  '/livekit-client.e2ee.worker.js': ['node_modules/livekit-client/dist/livekit-client.e2ee.worker.js', 'text/javascript'],
};
const server = http.createServer((req, res) => {
  const f = files[req.url];
  if (!f) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { 'content-type': f[1] });
  fs.createReadStream(path.join(__dirname, f[0])).pipe(res);
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
  const browser = await chromium.launch({
    args: [
      '--use-fake-ui-for-media-stream',
      '--use-fake-device-for-media-stream',
      // Test only: LiveKit and the browsers share 127.0.0.1.
      '--allow-loopback-in-peer-connection',
      '--disable-features=WebRtcHideLocalIpsWithMdns',
    ],
  });
  const fail = [];
  try {
    const root = crypto.randomBytes(32);
    const room = roomName(hkdf(root, 'join'));
    const frameKey = b64u(hkdf(root, 'frame'));
    const eveKey = b64u(hkdf(crypto.randomBytes(32), 'frame'));
    const wsUrl = LIVEKIT_HTTP.replace(/^http/, 'ws');

    const page = async () => {
      const ctx = await browser.newContext();
      const p = await ctx.newPage();
      p.on('pageerror', (e) => console.error('page error:', e.message));
      await p.goto(`http://localhost:${PORT}/`);
      return p;
    };
    const [alice, bob, eve] = [await page(), await page(), await page()];
    const std = (k) => Buffer.from(k, 'base64url').toString('base64');
    await alice.evaluate((a) => window.joinCall(a), { url: wsUrl, token: token(room), frameKey: std(frameKey), publish: true });
    await bob.evaluate((a) => window.joinCall(a), { url: wsUrl, token: token(room), frameKey: std(frameKey), publish: false });
    await eve.evaluate((a) => window.joinCall(a), { url: wsUrl, token: token(room), frameKey: std(eveKey), publish: false });

    await sleep(10000);
    const rb = await bob.evaluate(() => window.report());
    const re = await eve.evaluate(() => window.report());
    console.log('bob', JSON.stringify(rb));
    console.log('eve', JSON.stringify(re));

    if (!rb.e2ee || !re.e2ee) fail.push('E2EE not enabled on a subscriber');
    if (!(rb.framesDecoded > 30)) fail.push(`Bob decoded only ${rb.framesDecoded} frames with the right key`);
    if (rb.encryptionErrors !== 0) fail.push(`Bob saw ${rb.encryptionErrors} encryption errors`);
    if (!(re.bytesReceived > 10000)) fail.push(`Eve received only ${re.bytesReceived} bytes (no media reached her)`);
    if (re.framesDecoded !== 0) fail.push(`Eve decoded ${re.framesDecoded} frames with the wrong key`);
    if (!(re.encryptionErrors > 0)) fail.push('Eve saw no encryption error');
  } finally {
    await browser.close();
    server.close();
  }
  if (fail.length) {
    console.error('FAIL\n- ' + fail.join('\n- '));
    process.exit(1);
  }
  console.log('PASS: right key decodes, wrong key decodes nothing');
})().catch((e) => { console.error(e); process.exit(1); });
