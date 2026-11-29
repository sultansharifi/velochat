// End-to-end passkey test (see run.sh). Serves an empty same-origin page on
// WEB_PORT, forwards /v1/* to the real server at API, and drives Chromium
// with a CDP virtual authenticator (internal, resident keys, user
// verification). Every check below hits the real server and database.
const http = require('http');
const { chromium } = require('playwright');

const API = new URL(process.env.API || 'http://127.0.0.1:18080');
const WEB_PORT = Number(process.env.WEB_PORT || 18443);

const proxy = http.createServer((req, res) => {
  if (!req.url.startsWith('/v1/')) {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end('<!doctype html><title>velochat e2e</title>');
  }
  const up = http.request({ host: API.hostname, port: API.port, path: req.url, method: req.method,
    headers: { ...req.headers, host: API.host } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  up.on('error', () => { res.writeHead(502); res.end(); });
  req.pipe(up);
}).listen(WEB_PORT);
// A second site that is NOT in VELOCHAT_ALLOWED_ORIGINS.
const other = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<!doctype html><title>other site</title>');
}).listen(WEB_PORT + 1);

// Runs inside the page. Helpers are attached to window once.
const helpers = () => {
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const post = async (path, body, token) => {
    const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json',
      ...(token ? { authorization: 'Bearer ' + token } : {}) }, body: JSON.stringify(body) });
    let json = null; try { json = await r.json(); } catch {}
    return { status: r.status, json };
  };
  const newDevice = async () => {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    const pub = await crypto.subtle.exportKey('raw', kp.publicKey);
    const ik = crypto.getRandomValues(new Uint8Array(33));
    return { kp, keys: { identity_key: b64u(ik), registration_id: 1 + Math.floor(Math.random() * 16000), auth_key: b64u(pub) } };
  };
  const register = async (username, device) => {
    const s = await post('/v1/register/start', { username });
    if (s.status !== 200) return { stage: 'start', ...s };
    const cred = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(s.json.options.publicKey) });
    const f = await post('/v1/register/finish', { ceremony_id: s.json.ceremony_id, credential: cred.toJSON(), device: device.keys });
    return { stage: 'finish', ...f, ceremony_id: s.json.ceremony_id, credential: cred.toJSON() };
  };
  const login = async (username, device) => {
    const s = await post('/v1/login/start', { username });
    if (s.status !== 200) return { stage: 'start', ...s };
    const cred = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(s.json.options.publicKey) });
    const body = { ceremony_id: s.json.ceremony_id, credential: cred.toJSON(), device: device.keys };
    const f = await post('/v1/login/finish', body);
    return { stage: 'finish', ...f, body };
  };
  const refresh = async (refreshToken, kp, tsOffset = 0) => {
    const raw = unb64u(refreshToken);
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
    const ctx = new TextEncoder().encode('velochat-refresh-v1\0');
    const ts = Math.floor(Date.now() / 1000) + tsOffset;
    const t = new Uint8Array(8); new DataView(t.buffer).setBigUint64(0, BigInt(ts));
    const msg = new Uint8Array([...ctx, ...h, ...t]);
    const sig = await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, msg);
    return post('/v1/session/refresh', { refresh_token: refreshToken, timestamp: ts, signature: b64u(sig) });
  };
  const whoami = async (token) => {
    const r = await fetch('/v1/session', { headers: { authorization: 'Bearer ' + token } });
    let json = null; try { json = await r.json(); } catch {}
    return { status: r.status, json };
  };
  window.vc = { post, newDevice, register, login, refresh, whoami };
};

const results = [];
const check = (name, ok, detail) => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || detail === undefined ? '' : ' :: ' + JSON.stringify(detail)}`);
};

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') console.log('page error:', m.text()); });
  await page.goto(`http://localhost:${WEB_PORT}/`);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true } });
  await page.evaluate(helpers);

  const user = 'e2e_' + Math.random().toString(36).slice(2, 10);

  // 1. Sign up with a passkey; first device registered; session issued.
  const reg = await page.evaluate(async (u) => {
    const d = await vc.newDevice(); window.dev1 = d;
    const r = await vc.register(u, d); window.reg = r; return r;
  }, user);
  check('E01 sign-up with passkey returns tokens', reg.status === 200 && !!reg.json?.access_token && !!reg.json?.refresh_token, reg);
  const who1 = await page.evaluate(() => vc.whoami(reg.json.access_token));
  check('E02 access token works and names this account and device',
    who1.status === 200 && who1.json.account_id === reg.json.account_id && who1.json.device_id === reg.json.device_id, who1);

  // 2. Ceremony replay and duplicates.
  const replayReg = await page.evaluate(() => vc.post('/v1/register/finish', { ceremony_id: reg.ceremony_id, credential: reg.credential, device: dev1.keys }));
  check('E03 replaying a finished sign-up ceremony is refused (401)', replayReg.status === 401, replayReg);
  const dup = await page.evaluate((u) => vc.post('/v1/register/start', { username: u }), user);
  check('E04 taken username is refused (409)', dup.status === 409 && dup.json?.error === 'username_taken', dup);
  const badName = await page.evaluate(() => vc.post('/v1/register/start', { username: 'No Spaces!' }));
  check('E05 invalid username is refused (400)', badName.status === 400, badName);
  const badDev = await page.evaluate(async (u) => {
    const s = await vc.post('/v1/register/start', { username: u + 'x' });
    return vc.post('/v1/register/finish', { ceremony_id: s.json.ceremony_id, credential: reg.credential,
      device: { ...dev1.keys, auth_key: 'AAAA' } });
  }, user);
  check('E06 malformed device key is refused (400)', badDev.status === 400, badDev);

  // 3. Refresh with device proof of possession.
  const ref = await page.evaluate(async () => (window.ref1 = await vc.refresh(reg.json.refresh_token, dev1.kp)));
  check('E07 refresh signed by the device key rotates tokens', ref.status === 200 && ref.json.refresh_token !== reg.json.refresh_token, ref);
  const ref2 = await page.evaluate(async () => { const d = await vc.newDevice(); return vc.refresh(reg.json.refresh_token, d.kp); });
  check('E08 refresh signed by another key is refused', ref2.status === 401, ref2);

  // 4. Sign in on a second device with the same passkey.
  const log = await page.evaluate(async (u) => {
    const d = await vc.newDevice(); window.dev2 = d;
    const r = await vc.login(u, d); window.log = r; return r;
  }, user);
  check('E09 sign-in with passkey on a new device returns tokens', log.status === 200 && !!log.json?.access_token, log);
  check('E10 same account, different device',
    log.json?.account_id === reg.json.account_id && log.json?.device_id !== reg.json.device_id, log.json);
  const replayLog = await page.evaluate(() => vc.post('/v1/login/finish', log.body));
  check('E11 replaying a finished sign-in ceremony is refused (401)', replayLog.status === 401, replayLog);
  const ref3 = await page.evaluate(async () => (window.ref3 = await vc.refresh(log.json.refresh_token, dev2.kp)));
  check('E12 second device refreshes with its own key', ref3.status === 200, ref3);
  const ref4 = await page.evaluate(() => vc.refresh(log.json.refresh_token, dev1.kp));
  check('E13 first device key cannot refresh second device session', ref4.status === 401, ref4);

  // 5. Unknown user and a ceremony for another user.
  const unknown = await page.evaluate(() => vc.post('/v1/login/start', { username: 'nobody_here_1' }));
  check('E14 unknown username gets the generic 401', unknown.status === 401 && unknown.json?.error === 'invalid_token', unknown);
  const cross = await page.evaluate(async (u) => {
    const d = await vc.newDevice();
    const other = await vc.register(u + 'y', d);   // a second account, own passkey
    const s = await vc.post('/v1/login/start', { username: u });  // ceremony for the first account
    // Answer the first account's challenge with the second account's passkey.
    const opts = PublicKeyCredential.parseRequestOptionsFromJSON(s.json.options.publicKey);
    opts.allowCredentials = [{ type: 'public-key', id: Uint8Array.from(atob(other.credential.rawId.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)) }];
    const cred = await navigator.credentials.get({ publicKey: opts });
    return vc.post('/v1/login/finish', { ceremony_id: s.json.ceremony_id, credential: cred.toJSON(), device: d.keys });
  }, user);
  check('E15 another account\'s passkey cannot answer this account\'s challenge', cross.status === 401, cross);

  // 6. Logout ends only that device; the other keeps working. (Device 2's
  // current access token is the one from its refresh in E12.)
  const out = await page.evaluate(async () => {
    const t = ref3.json.access_token;
    const lo = await fetch('/v1/session/logout', { method: 'POST', headers: { authorization: 'Bearer ' + t } });
    return { lo: lo.status, after: (await vc.whoami(t)).status };
  });
  check('E16 logout on device 2 ends its session', out.lo === 204 && out.after === 401, out);
  const still = await page.evaluate(() => vc.whoami(ref1.json.access_token));
  check('E17 device 1 session is unaffected', still.status === 200, still);

  // 7. CORS: the allowed web origin may call the API directly (another
  // origin); any other site may not read responses.
  const direct = await page.evaluate(async (api) => {
    const r = await fetch(api + '/v1/session', { headers: { authorization: 'Bearer ' + ref1.json.access_token } });
    return { status: r.status, body: await r.json(), rid: r.headers.get('x-request-id') };
  }, API.origin);
  check('E18 allowed origin can call the API cross-origin with a bearer token',
    direct.status === 200 && direct.body.account_id === reg.json.account_id && !!direct.rid, direct);
  const token = await page.evaluate(() => ref1.json.access_token);
  const evil = await ctx.newPage();
  await evil.goto(`http://localhost:${WEB_PORT + 1}/`);
  const blocked = await evil.evaluate(async ([api, t]) => {
    try {
      const r = await fetch(api + '/v1/session', { headers: { authorization: 'Bearer ' + t } });
      return { read: true, status: r.status };
    } catch (e) { return { read: false, error: String(e) }; }
  }, [API.origin, token]);
  check('E19 a site not on the list cannot read API responses', blocked.read === false, blocked);
  await evil.close();

  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await browser.close();
  proxy.close();
  other.close();
  const failed = results.filter((r) => !r).length;
  console.log(failed ? `${failed} of ${results.length} FAILED` : `ALL ${results.length} PASSKEY E2E CHECKS PASSED`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
