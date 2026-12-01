// Run with: node --test scripts/message-status.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { messageStatus, messagePreview } from '../src/lib/messageStatus.js';

const pair = ['alice@x.test', 'bob@x.test'];
const group = ['alice@x.test', 'bob@x.test', 'carol@x.test'];
const base = { id: 'm1', sender_email: 'alice@x.test', read_by: ['alice@x.test'], delivered_to: [] };

test('optimistic message is pending', () => {
  assert.equal(messageStatus({ ...base, id: 'temp-1' }, pair), 'pending');
});

test('stored but not delivered: one tick', () => {
  assert.equal(messageStatus(base, pair), 'sent');
});

test('delivered to the other person: two grey ticks', () => {
  assert.equal(messageStatus({ ...base, delivered_to: ['bob@x.test'] }, pair), 'delivered');
});

test('read by the other person: blue ticks', () => {
  assert.equal(messageStatus({ ...base, delivered_to: ['bob@x.test'], read_by: ['alice@x.test', 'bob@x.test'] }, pair), 'read');
});

test('sender alone in read_by never counts as read (old bug)', () => {
  assert.equal(messageStatus({ ...base, read_by: ['ALICE@x.test'] }, pair), 'sent');
});

test('group needs every member', () => {
  assert.equal(messageStatus({ ...base, delivered_to: ['bob@x.test'] }, group), 'sent');
  assert.equal(messageStatus({ ...base, delivered_to: ['bob@x.test', 'carol@x.test'] }, group), 'delivered');
  assert.equal(messageStatus({ ...base, delivered_to: ['bob@x.test', 'carol@x.test'], read_by: ['bob@x.test'] }, group), 'delivered');
  assert.equal(messageStatus({ ...base, read_by: ['bob@x.test', 'Carol@x.test'] }, group), 'read');
});

test('preview falls back to media labels', () => {
  assert.equal(messagePreview({ content: '', message_type: 'image' }), '🖼 Photo');
  assert.equal(messagePreview({ content: ' hi\nthere ' }), 'hi there');
});
