import test from 'node:test';
import assert from 'node:assert/strict';
import { isMediaExpired, isTemporaryPath, EXPIRING_KINDS, MEDIA_TTL_MS } from '../src/lib/mediaExpiry.js';

const uid = '00000000-0000-0000-0000-00000000000a';
const now = Date.parse('2026-12-02T12:00:00Z');
const at = (h) => new Date(now - h * 3600_000).toISOString();

test('photos, videos and voice messages expire; nothing else', () => {
  assert.deepEqual([...EXPIRING_KINDS].sort(), ['audio', 'image', 'video']);
  assert.equal(MEDIA_TTL_MS, 86_400_000);
  assert.ok(isTemporaryPath(`${uid}/t-abc.bin`));
  assert.ok(!isTemporaryPath(`${uid}/abc.bin`));
  assert.ok(!isTemporaryPath(`${uid}/avatar-t-.jpg`));
  assert.ok(!isTemporaryPath(null));
});

test('expired only after 24 hours, and only temporary files', () => {
  const msg = (h, path) => ({ created_date: at(h), file: { path } });
  assert.equal(isMediaExpired(msg(23.9, `${uid}/t-a.bin`), now), false);
  assert.equal(isMediaExpired(msg(24, `${uid}/t-a.bin`), now), true);
  assert.equal(isMediaExpired(msg(500, `${uid}/a.bin`), now), false);
  assert.equal(isMediaExpired({ created_date: at(30), file_url: `${uid}/t-old.bin` }, now), true);
  assert.equal(isMediaExpired({ created_date: at(30), content: 'text only' }, now), false);
});
