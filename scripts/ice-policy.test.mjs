// Run with: node --test scripts/ice-policy.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyIpPrivacy } from '../src/lib/icePolicy.js';

test('TURN present: relay-only, STUN removed', () => {
  const { config, relayOnly } = applyIpPrivacy({
    iceServers: [
      { urls: ['stun:stun.cloudflare.com:3478', 'turn:turn.example.org:3478?transport=udp', 'turns:turn.example.org:443'], username: 'u', credential: 'c' },
      { urls: 'stun:stun.l.google.com:19302' },
    ],
  });
  assert.equal(relayOnly, true);
  assert.equal(config.iceTransportPolicy, 'relay');
  assert.deepEqual(config.iceServers, [
    { urls: ['turn:turn.example.org:3478?transport=udp', 'turns:turn.example.org:443'], username: 'u', credential: 'c' },
  ]);
  assert.ok(!JSON.stringify(config).includes('stun:'));
});

test('TURN as a plain string url', () => {
  const { config, relayOnly } = applyIpPrivacy({ iceServers: [{ urls: 'TURN:t.example:3478', username: 'u', credential: 'c' }] });
  assert.equal(relayOnly, true);
  assert.deepEqual(config.iceServers[0].urls, ['TURN:t.example:3478']);
});

test('STUN only: unchanged, not relay-only', () => {
  const input = { iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] };
  const { config, relayOnly } = applyIpPrivacy(input);
  assert.equal(relayOnly, false);
  assert.equal(config.iceTransportPolicy, undefined);
  assert.deepEqual(config.iceServers, input.iceServers);
});

test('missing or malformed config does not throw', () => {
  assert.equal(applyIpPrivacy(undefined).relayOnly, false);
  assert.equal(applyIpPrivacy({ iceServers: 'x' }).relayOnly, false);
  assert.equal(applyIpPrivacy({ iceServers: [null, {}] }).relayOnly, false);
});
