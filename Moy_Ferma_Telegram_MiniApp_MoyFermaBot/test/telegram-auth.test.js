'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { validateInitData, createSessionToken, validateSessionToken, TelegramAuthError } = require('../lib/telegram-auth');

function signedInitData(botToken, fields) {
  const entries = Object.entries(fields).sort(([a], [b]) => a.localeCompare(b));
  const check = entries.map(([k, v]) => `${k}=${v}`).join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
  const hash = crypto.createHmac('sha256', secret).update(check).digest('hex');
  return new URLSearchParams([...entries, ['hash', hash]]).toString();
}

test('accepts a valid Telegram Mini App signature', () => {
  const now = 1_800_000_000;
  const token = '123456:TEST_TOKEN';
  const initData = signedInitData(token, {
    auth_date: String(now),
    user: JSON.stringify({ id: 123456789, first_name: 'Javlon', username: 'javlon' }),
    query_id: 'query-1'
  });
  const result = validateInitData(initData, token, { now: now * 1000 });
  assert.equal(result.user.id, '123456789');
  assert.equal(result.user.username, 'javlon');
});

test('rejects a tampered Telegram payload', () => {
  const now = 1_800_000_000;
  const token = '123456:TEST_TOKEN';
  const initData = signedInitData(token, { auth_date: String(now), user: JSON.stringify({ id: 123 }) })
    .replace('id%22%3A123', 'id%22%3A456');
  assert.throws(() => validateInitData(initData, token, { now: now * 1000 }), TelegramAuthError);
});

test('rejects expired Telegram data', () => {
  const token = '123456:TEST_TOKEN';
  const initData = signedInitData(token, { auth_date: '100', user: JSON.stringify({ id: 123 }) });
  assert.throws(() => validateInitData(initData, token, { now: 2_000_000_000 * 1000, maxAgeSeconds: 60 }), /expired/);
});


test('creates and validates a signed app session token', () => {
  const now = 1_800_000_000;
  const user = { id: '123456789', first_name: 'Javlon', username: 'javlon' };
  const issued = createSessionToken(user, 'test-session-secret', { now: now * 1000, ttlSeconds: 3600 });
  const result = validateSessionToken(issued.token, 'test-session-secret', { now: (now + 120) * 1000 });
  assert.equal(result.user.id, user.id);
  assert.equal(result.user.username, 'javlon');
  assert.equal(result.expiresAt, now + 3600);
});

test('rejects a tampered session token', () => {
  const now = 1_800_000_000;
  const issued = createSessionToken({ id: '123' }, 'test-session-secret', { now: now * 1000 });
  const tampered = issued.token.slice(0, -1) + (issued.token.endsWith('a') ? 'b' : 'a');
  assert.throws(() => validateSessionToken(tampered, 'test-session-secret', { now: now * 1000 }), TelegramAuthError);
});

test('rejects an expired session token', () => {
  const now = 1_800_000_000;
  const issued = createSessionToken({ id: '123' }, 'test-session-secret', { now: now * 1000, ttlSeconds: 300 });
  assert.throws(() => validateSessionToken(issued.token, 'test-session-secret', { now: (now + 301) * 1000 }), /expired/);
});
