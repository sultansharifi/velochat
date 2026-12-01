import test from 'node:test';
import assert from 'node:assert/strict';
import { mergePage, olderCursor, toChronological, PAGE_SIZE } from '../src/lib/messagePaging.js';

const msg = (id, t, extra = {}) => ({ id, created_date: new Date(Date.UTC(2026, 0, 1, 0, 0, t)).toISOString(), sender_email: 'a@x', content: id, ...extra });

test('newest page is shown oldest-first', () => {
  const page = toChronological([msg('m3', 3), msg('m2', 2), msg('m1', 1)]);
  assert.deepEqual(page.map(m => m.id), ['m1', 'm2', 'm3']);
});

test('conversation over 100 messages shows the newest ones (regression)', () => {
  const all = Array.from({ length: 150 }, (_, i) => msg(`m${i}`, i));
  const newestFirst = [...all].reverse().slice(0, PAGE_SIZE);
  const shown = mergePage([], toChronological(newestFirst));
  assert.equal(shown.at(-1).id, 'm149');
  assert.equal(shown[0].id, 'm50');
});

test('polling the newest page keeps older pages already loaded', () => {
  const older = [msg('m1', 1), msg('m2', 2)];
  const latest = [msg('m3', 3), msg('m4', 4)];
  const merged = mergePage([...older, msg('m3', 3)], latest);
  assert.deepEqual(merged.map(m => m.id), ['m1', 'm2', 'm3', 'm4']);
});

test('loading an older page prepends without duplicates', () => {
  const merged = mergePage([msg('m3', 3), msg('m4', 4)], [msg('m2', 2), msg('m3', 3)]);
  assert.deepEqual(merged.map(m => m.id), ['m2', 'm3', 'm4']);
});

test('temp message is replaced by its server row exactly once', () => {
  const temp = { id: 'temp-1', created_date: msg('x', 10).created_date, sender_email: 'a@x', content: 'hi' };
  const merged = mergePage([msg('m1', 1), temp], [msg('m1', 1), msg('s1', 9, { content: 'hi' })]);
  assert.deepEqual(merged.map(m => m.id), ['m1', 's1']);
});

test('two identical texts: one arrived, one still pending', () => {
  const t1 = { id: 'temp-1', created_date: msg('x', 10).created_date, sender_email: 'a@x', content: 'ok' };
  const t2 = { id: 'temp-2', created_date: msg('x', 11).created_date, sender_email: 'a@x', content: 'ok' };
  const merged = mergePage([t1, t2], [msg('s1', 9, { content: 'ok' })]);
  assert.deepEqual(merged.map(m => m.id), ['s1', 'temp-2']);
});

test('an old identical message already on screen does not swallow a new temp', () => {
  const old = msg('s0', 1, { content: 'ok' });
  const temp = { id: 'temp-1', created_date: msg('x', 10).created_date, sender_email: 'a@x', content: 'ok' };
  const merged = mergePage([old, temp], [old]);
  assert.deepEqual(merged.map(m => m.id), ['s0', 'temp-1']);
});

test('older cursor ignores temps and finds the oldest real message', () => {
  const temp = { id: 'temp-1', created_date: msg('x', 0).created_date };
  assert.equal(olderCursor([temp, msg('m5', 5), msg('m2', 2)]), msg('m2', 2).created_date);
  assert.equal(olderCursor([temp]), null);
});
