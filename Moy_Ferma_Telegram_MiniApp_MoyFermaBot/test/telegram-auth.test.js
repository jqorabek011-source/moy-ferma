'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { validateInitData, validateTelegramIdToken, createSessionToken, validateSessionToken, TelegramAuthError } = require('../lib/telegram-auth');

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

function signedOidcToken(privateKey, claims, kid = 'test-key') {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const data = `${header}.${payload}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(data), privateKey).toString('base64url');
  return `${data}.${signature}`;
}

test('accepts a valid Telegram OIDC ID token', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-key', alg: 'RS256', use: 'sig' };
  const now = 1_800_000_000;
  const nonce = 'one-time-nonce';
  const token = signedOidcToken(privateKey, {
    iss: 'https://oauth.telegram.org', aud: '987654321', sub: 'subject',
    id: 123456789, name: 'Javlon Test', given_name: 'Javlon', family_name: 'Test',
    preferred_username: 'javlon', nonce, iat: now, exp: now + 300
  });
  const user = await validateTelegramIdToken(token, {
    clientId: '987654321', nonce, now: now * 1000,
    fetchImpl: async () => ({ ok: true, json: async () => ({ keys: [jwk] }) })
  });
  assert.equal(user.id, '123456789');
  assert.equal(user.first_name, 'Javlon');
  assert.equal(user.username, 'javlon');
});

test('rejects a Telegram OIDC token with a mismatched nonce', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'nonce-key', alg: 'RS256', use: 'sig' };
  const now = 1_800_000_000;
  const token = signedOidcToken(privateKey, {
    iss: 'https://oauth.telegram.org', aud: '987654321', id: 123,
    nonce: 'wrong-nonce', iat: now, exp: now + 300
  }, 'nonce-key');
  await assert.rejects(() => validateTelegramIdToken(token, {
    clientId: '987654321', nonce: 'expected-nonce', now: now * 1000,
    fetchImpl: async () => ({ ok: true, json: async () => ({ keys: [jwk] }) })
  }), TelegramAuthError);
});


test('preserves website guest identity in a signed session token', () => {
  const now = 1_800_000_000;
  const user = { id: '9000000000000001234', guest_id: 'guest-uuid-1234', auth_type: 'guest', first_name: 'Веб фойдаланувчи' };
  const issued = createSessionToken(user, 'test-session-secret', { now: now * 1000, ttlSeconds: 86400 });
  const result = validateSessionToken(issued.token, 'test-session-secret', { now: (now + 120) * 1000 });
  assert.equal(result.user.id, user.id);
  assert.equal(result.user.auth_type, 'guest');
  assert.equal(result.user.guest_id, user.guest_id);
});

test('preserves buyer farm context inside the signed app session', () => {
  const now = 1_800_000_000;
  const user = {
    id: '640102633',
    auth_type: 'telegram',
    farm_id: '11111111-1111-4111-8111-111111111111'
  };
  const issued = createSessionToken(user, 'test-session-secret', { now: now * 1000, ttlSeconds: 86400 });
  const result = validateSessionToken(issued.token, 'test-session-secret', { now: (now + 120) * 1000 });
  assert.equal(result.user.farm_id, user.farm_id);
  assert.equal(result.user.auth_type, 'telegram');
});
