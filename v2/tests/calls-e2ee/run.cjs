// Real end-to-end call encryption test: Chromium participants in real
// LiveKit rooms, frame keys from Velochat's call key schedule.
//
// Encrypted room: Alice publishes camera, microphone and a screen share
// with LiveKit E2EE under the call's frame key.
//   - Bob has the frame key: he must decode all three.
//   - Eve has a valid join token but another key: she must decode nothing.
//   - Sam joins with no E2EE at all, which is what the SFU itself (or
//     anyone with access to it) has: he must decode nothing either.
// Control room: the same publish without E2EE, watched by a participant
// without E2EE, must decode. It shows the zeros above come from the
// encryption, not from a broken measurement.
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
const ALL = ['camera', 'microphone', 'screen'];
// LiveKit's names for the sources in report().
const SRC = { camera: 'camera', microphone: 'microphone', screen: 'screen_share' };

(async () => {
  await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
  const browser = await chromium.launch({
    args: [
      '--use-fake-ui-for-media-stream',
      '--use-fake-device-for-media-stream',
      // Picks the fake screen for getDisplayMedia without a prompt.
      '--auto-select-desktop-capture-source=Entire screen',
      '--autoplay-policy=no-user-gesture-required',
      // Test only: LiveKit and the browsers share 127.0.0.1.
      '--allow-loopback-in-peer-connection',
      '--disable-features=WebRtcHideLocalIpsWithMdns',
    ],
  });
  const fail = [];
  const check = (ok, msg) => { if (!ok) fail.push(msg); };
  try {
    const wsUrl = LIVEKIT_HTTP.replace(/^http/, 'ws');
    const std = (k) => Buffer.from(k).toString('base64');
    const page = async () => {
      const ctx = await browser.newContext();
      const p = await ctx.newPage();
      p.on('pageerror', (e) => console.error('page error:', e.message));
      await p.goto(`http://localhost:${PORT}/`);
      return p;
    };
    const join = (p, room, key, publish) =>
      p.evaluate((a) => window.joinCall(a), {
        url: wsUrl, token: token(room), frameKey: key ? std(key) : null, publish,
      });

    // Encrypted room.
    const root = crypto.randomBytes(32);
    const room = roomName(hkdf(root, 'join'));
    const frameKey = hkdf(root, 'frame');
    const eveKey = hkdf(crypto.randomBytes(32), 'frame');
    const [alice, bob, eve, sam] = [await page(), await page(), await page(), await page()];
    await join(alice, room, frameKey, ALL);
    await join(bob, room, frameKey, []);
    await join(eve, room, eveKey, []);
    await join(sam, room, null, []);

    // Control room: nothing encrypted.
    const plainRoom = roomName(crypto.randomBytes(32));
    const [carol, sam2] = [await page(), await page()];
    await join(carol, plainRoom, null, ALL);
    await join(sam2, plainRoom, null, []);

    await sleep(12000);
    const src = (who, s) => r[who].sources[SRC[s]] || { framesDecoded: 0, bytesReceived: 0, audioEnergy: 0, samples: 0 };
    const r = {};
    for (const [name, p] of Object.entries({ bob, eve, sam, sam2 })) {
      r[name] = await p.evaluate(() => window.report());
      const { spectrum, pictures, ...rest } = r[name];
      console.log(name, JSON.stringify(rest));
    }
    // The fake microphone plays a steady tone. Find its frequency bin in
    // the unencrypted control and measure what share of each listener's
    // heard power sits within two bins of it: high means the tone is
    // audible, low means noise or silence.
    const ref = r.sam2.spectrum;
    let tone = 1;
    for (let i = 1; i < ref.length; i++) if (ref[i] > ref[tone]) tone = i;
    const toneShare = (a) => {
      let total = 0, near = 0;
      a.forEach((x, i) => { total += x; if (Math.abs(i - tone) <= 2) near += x; });
      return total ? near / total : 0;
    };
    for (const n of Object.keys(r)) console.log(n, 'tone share', toneShare(r[n].spectrum).toFixed(4));
    // Mean absolute grey-level difference from the control's picture.
    const picDiff = (who, s) => {
      const a = r[who].pictures[SRC[s]], b = r.sam2.pictures[SRC[s]];
      if (!a || !a.frames) return null;
      return a.mean.reduce((d, x, i) => d + Math.abs(x - b.mean[i]), 0) / a.mean.length;
    };
    for (const n of Object.keys(r)) for (const s of ['camera', 'screen']) {
      console.log(n, s, 'frames', r[n].pictures[SRC[s]]?.frames || 0, 'diff', picDiff(n, s));
    }

    check(r.bob.e2ee && r.eve.e2ee, 'E2EE not enabled on a keyed subscriber');
    check(!r.sam.e2ee && !r.sam2.e2ee, 'observer unexpectedly has E2EE');
    for (const who of ['bob', 'eve', 'sam', 'sam2']) {
      for (const s of ALL) {
        // Media must reach every subscriber, or a zero below proves nothing.
        check(src(who, s).bytesReceived > 2000, `${who} received only ${src(who, s).bytesReceived} bytes of ${s}`);
      }
    }
    // Right key, and the control: video decodes and shows the picture, the
    // tone is audible.
    for (const s of ['camera', 'screen']) {
      check(picDiff('bob', s) !== null && picDiff('bob', s) < 10, `Bob's ${s} picture differs from the control (${picDiff('bob', s)})`);
    }
    for (const who of ['bob', 'sam2']) {
      check(src(who, 'camera').framesDecoded > 30, `${who} decoded only ${src(who, 'camera').framesDecoded} camera frames`);
      check(src(who, 'screen').framesDecoded > 5, `${who} decoded only ${src(who, 'screen').framesDecoded} screen frames`);
      check(toneShare(r[who].spectrum) > 0.3, `${who} did not hear the tone (share ${toneShare(r[who].spectrum)})`);
    }
    check(r.bob.encryptionErrors === 0, `Bob saw ${r.bob.encryptionErrors} encryption errors`);
    // Wrong key and no key: no picture and no tone. Eve's E2EE layer drops
    // every frame it cannot authenticate. Sam has no E2EE layer, so his
    // decoders get the ciphertext itself: the VP8 decoder rejects almost
    // all of it but may turn the odd frame into noise (its few header
    // bytes are left unencrypted), and Opus plays noise rather than
    // silence. What matters is that none of it is the publisher's content.
    for (const who of ['eve', 'sam']) {
      for (const s of ['camera', 'screen']) {
        const n = src(who, s).framesDecoded, ctl = src('sam2', s).framesDecoded;
        check(n <= ctl * 0.05, `${who} decoded ${n} ${s} frames without the key (control ${ctl})`);
        const d = picDiff(who, s);
        check(d === null || d > 20, `${who}'s ${s} frames look like the real picture (difference ${d})`);
      }
      check(toneShare(r[who].spectrum) < 0.2, `${who} heard the tone without the key (share ${toneShare(r[who].spectrum)})`);
    }
    check(r.eve.encryptionErrors > 0, 'Eve saw no encryption error');
  } finally {
    await browser.close();
    server.close();
  }
  if (fail.length) {
    console.error('FAIL\n- ' + fail.join('\n- '));
    process.exit(1);
  }
  console.log('PASS: camera, microphone and screen share decode only with the frame key; ' +
    'the SFU view and a wrong key get nothing; the unencrypted control decodes');
})().catch((e) => { console.error(e); process.exit(1); });
