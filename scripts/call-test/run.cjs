// Browser test for call media fallback (scripts/call-test/harness.html).
// Usage: node scripts/call-test/run.cjs   (serves the repo root on :4179)
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../..');
const srv = http.createServer((req, res) => {
  const p = path.join(root, decodeURIComponent(req.url.split('?')[0]));
  if (!p.startsWith(root) || !fs.existsSync(p)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': p.endsWith('.js') ? 'text/javascript' : 'text/html' });
  fs.createReadStream(p).pipe(res);
}).listen(4179);

const cases = [
  ['video call, both have camera+mic', { type: 'video', caller: { camera: true, mic: true }, callee: { camera: true, mic: true } },
    r => r.callerSends.join() === 'audio,video' && r.callerReceivesFlowing.video && r.callerReceivesFlowing.audio && r.calleeReceivesFlowing.video],
  ['video call, CALLER has no camera (laptop case)', { type: 'video', caller: { camera: false, mic: true }, callee: { camera: true, mic: true } },
    r => r.callerSends.join() === 'audio' && r.callerReceivesFlowing.video === true && r.calleeReceivesFlowing.audio === true && !r.calleeReceivesFlowing.video && r.callerNotice !== ''],
  ['video call, CALLEE has no camera (laptop answers)', { type: 'video', caller: { camera: true, mic: true }, callee: { camera: false, mic: true } },
    r => r.calleeSends.join() === 'audio' && r.calleeReceivesFlowing.video === true && r.callerReceivesFlowing.audio === true && r.calleeNotice !== ''],
  ['video call, caller has neither camera nor mic', { type: 'video', caller: { camera: false, mic: false }, callee: { camera: true, mic: true } },
    r => r.callerSends.length === 0 && r.callerReceivesFlowing.video && r.callerReceivesFlowing.audio],
  ['voice call, both have mic', { type: 'voice', caller: { camera: false, mic: true }, callee: { camera: false, mic: true } },
    r => r.callerReceivesFlowing.audio && r.calleeReceivesFlowing.audio && !('video' in r.callerReceivesFlowing)],
  ['video call, CALLER shares screen', { type: 'video', caller: { camera: true, mic: true }, callee: { camera: true, mic: true }, share: 'caller' },
    r => r.shareBytes > 0 && r.afterStopSenderIsCamera],
  ['video call, CALLEE with no camera shares screen', { type: 'video', caller: { camera: true, mic: true }, callee: { camera: false, mic: true }, share: 'callee' },
    r => r.shareBytes > 0 && r.remoteStreamTracks.includes('audio')],
  ['video call, camera+mic restart after page returns', { type: 'video', caller: { camera: true, mic: true }, callee: { camera: true, mic: true }, recover: true },
    r => r.recovered === true],
];

(async () => {
  const browser = await chromium.launch({ args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'] });
  const page = await browser.newPage();
  page.on('console', m => { if (m.type() === 'error') console.log('page error:', m.text()); });
  await page.goto('http://localhost:4179/scripts/call-test/harness.html');
  await page.waitForFunction(() => window.ready === true);
  let failed = 0;
  for (const [name, arg, ok] of cases) {
    const r = await page.evaluate(a => window.runCall(a), arg);
    const pass = ok(r);
    if (!pass) failed++;
    console.log(`${pass ? 'PASS' : 'FAIL'} ${name}\n     ${JSON.stringify(r)}`);
  }
  const w = await page.evaluate(() => window.runWriterOrder());
  const wpass = w.stored === 3 && w.types.join() === 'host,srflx,relay';
  if (!wpass) failed++;
  console.log(`${wpass ? 'PASS' : 'FAIL'} ICE candidate writes keep every candidate\n     ${JSON.stringify(w)}`);
  await browser.close(); srv.close();
  console.log(failed ? `${failed} FAILED` : 'ALL CALL TESTS PASSED');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); srv.close(); process.exit(1); });
