'use strict';

const crypto = require('node:crypto');

class TelegramAuthError extends Error {
  constructor(message, status = 401) {
    super(message);
    this.name = 'TelegramAuthError';
    this.status = status;
  }
}

/** Validate Telegram.WebApp.initData on the server using the bot token. */
function validateInitData(initData, botToken, options = {}) {
  if (!botToken) throw new Error('BOT_TOKEN is not configured');
  if (typeof initData !== 'string' || !initData.trim()) {
    throw new TelegramAuthError('Open this app from its Telegram bot.');
  }

  const params = new URLSearchParams(initData);
  const suppliedHash = params.get('hash');
  if (!suppliedHash || !/^[a-f0-9]{64}$/i.test(suppliedHash)) {
    throw new TelegramAuthError('Telegram authorization signature is missing.');
  }

  const authDate = Number(params.get('auth_date'));
  if (!Number.isInteger(authDate) || authDate <= 0) {
    throw new TelegramAuthError('Telegram authorization date is missing.');
  }

  const now = Math.floor((options.now ?? Date.now()) / 1000);
  const maxAge = Number(options.maxAgeSeconds ?? process.env.MAX_INIT_DATA_AGE_SECONDS ?? 86400);
  const futureTolerance = Number(options.futureToleranceSeconds ?? 60);
  if (authDate > now + futureTolerance || now - authDate > maxAge) {
    throw new TelegramAuthError('Telegram authorization has expired. Reopen the Mini App.');
  }

  const dataCheckString = [...params.entries()]
    .filter(([key]) => key !== 'hash')
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  // Telegram docs: secret_key = HMAC_SHA256(bot_token, key="WebAppData")
  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
  const calculatedHash = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest();
  const receivedHash = Buffer.from(suppliedHash, 'hex');
  if (receivedHash.length !== calculatedHash.length || !crypto.timingSafeEqual(receivedHash, calculatedHash)) {
    throw new TelegramAuthError('Telegram authorization signature is invalid.');
  }

  let user;
  try {
    user = JSON.parse(params.get('user') || 'null');
  } catch {
    throw new TelegramAuthError('Telegram user information is invalid.');
  }
  if (!user || !/^\d+$/.test(String(user.id ?? ''))) {
    throw new TelegramAuthError('A Telegram user account is required.');
  }

  return {
    user: {
      id: String(user.id),
      username: typeof user.username === 'string' ? user.username : null,
      first_name: typeof user.first_name === 'string' ? user.first_name : '',
      last_name: typeof user.last_name === 'string' ? user.last_name : '',
      language_code: typeof user.language_code === 'string' ? user.language_code : null,
      photo_url: typeof user.photo_url === 'string' ? user.photo_url : null
    },
    authDate,
    queryId: params.get('query_id') || null
  };
}


/** Validate the signed payload returned by Telegram's website Login Widget. */

let telegramJwksCache = { fetchedAt: 0, keys: [] };

/** Verify a Telegram Login OIDC ID token with Telegram's published JWKS. */
async function validateTelegramIdToken(idToken, options = {}) {
  const clientId = String(options.clientId || '');
  const nonce = String(options.nonce || '');
  if (!clientId || !nonce) throw new Error('Telegram Login is not configured.');
  if (typeof idToken !== 'string') throw new TelegramAuthError('Telegram ID token is missing.');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new TelegramAuthError('Telegram ID token is invalid.');
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw new TelegramAuthError('Telegram ID token is malformed.');
  }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
    throw new TelegramAuthError('Telegram ID token uses an unsupported signature.');
  }
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('Server fetch is unavailable.');
  const nowMs = options.now ?? Date.now();
  let keys = telegramJwksCache.keys;
  if (!keys.length || nowMs - telegramJwksCache.fetchedAt > 3600000 || !keys.some(key => key.kid === header.kid)) {
    let response;
    try {
      response = await fetchImpl(options.jwksUrl || 'https://oauth.telegram.org/.well-known/jwks.json', { cache: 'no-store' });
    } catch {
      throw Object.assign(new Error('Telegram authentication service is unreachable.'), { status: 502 });
    }
    if (!response.ok) throw Object.assign(new Error('Telegram authentication keys could not be loaded.'), { status: 502 });
    let jwks;
    try { jwks = await response.json(); } catch { throw Object.assign(new Error('Telegram authentication keys are invalid.'), { status: 502 }); }
    if (!Array.isArray(jwks.keys)) throw Object.assign(new Error('Telegram authentication keys are invalid.'), { status: 502 });
    telegramJwksCache = { fetchedAt: nowMs, keys: jwks.keys };
    keys = jwks.keys;
  }
  const jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA');
  if (!jwk) throw new TelegramAuthError('Telegram signing key was not found.');
  let signature, valid;
  try {
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    signature = Buffer.from(parts[2], 'base64url');
    valid = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), publicKey, signature);
  } catch {
    throw new TelegramAuthError('Telegram ID token signature is invalid.');
  }
  if (!valid) throw new TelegramAuthError('Telegram ID token signature is invalid.');
  const now = Math.floor(nowMs / 1000);
  const aud = Array.isArray(claims.aud) ? claims.aud.map(String) : [String(claims.aud || '')];
  if (claims.iss !== 'https://oauth.telegram.org' || !aud.includes(clientId)) {
    throw new TelegramAuthError('Telegram ID token was issued for another website.');
  }
  if (!Number.isInteger(claims.exp) || claims.exp <= now ||
      !Number.isInteger(claims.iat) || claims.iat > now + 60 ||
      claims.nonce !== nonce) {
    throw new TelegramAuthError('Telegram login expired or its one-time confirmation is invalid.');
  }
  const id = String(claims.id ?? '');
  if (!/^\d+$/.test(id)) throw new TelegramAuthError('Telegram profile information is missing. Enable the profile scope.');
  const nameParts = String(claims.name || '').trim().split(/\s+/).filter(Boolean);
  return {
    id,
    username: typeof claims.preferred_username === 'string' ? claims.preferred_username : null,
    first_name: typeof claims.given_name === 'string' ? claims.given_name : (nameParts[0] || ''),
    last_name: typeof claims.family_name === 'string' ? claims.family_name : nameParts.slice(1).join(' '),
    language_code: null,
    photo_url: typeof claims.picture === 'string' ? claims.picture : null
  };
}

/** Create a short-lived signed session token after successful Telegram initData validation. */
function createSessionToken(user, secret, options = {}) {
  if (!secret) throw new Error('SESSION_SECRET is not configured');
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  const ttl = Math.max(300, Math.min(30 * 86400, Number(options.ttlSeconds ?? 7 * 86400)));
  const payload = {
    iss: 'moy-ferma-miniapp',
    iat: now,
    exp: now + ttl,
    user: {
      id: String(user.id),
      username: typeof user.username === 'string' ? user.username : null,
      first_name: typeof user.first_name === 'string' ? user.first_name : '',
      last_name: typeof user.last_name === 'string' ? user.last_name : '',
      language_code: typeof user.language_code === 'string' ? user.language_code : null,
      photo_url: typeof user.photo_url === 'string' ? user.photo_url : null,
      auth_type: user.auth_type === 'guest' ? 'guest' : 'telegram',
      guest_id: typeof user.guest_id === 'string' ? user.guest_id : null,
      farm_id: typeof user.farm_id === 'string' ? user.farm_id : null
    }
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return { token: `${encoded}.${signature}`, expiresAt: payload.exp };
}

/** Validate an app session token previously issued after Telegram signature verification. */
function validateSessionToken(token, secret, options = {}) {
  if (!secret) throw new Error('SESSION_SECRET is not configured');
  if (typeof token !== 'string') throw new TelegramAuthError('App session is missing. Reopen the Mini App.');
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new TelegramAuthError('App session is invalid. Reopen the Mini App.');
  const expected = crypto.createHmac('sha256', secret).update(parts[0]).digest();
  let received;
  try { received = Buffer.from(parts[1], 'base64url'); } catch { throw new TelegramAuthError('App session is invalid. Reopen the Mini App.'); }
  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
    throw new TelegramAuthError('App session signature is invalid. Reopen the Mini App.');
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); }
  catch { throw new TelegramAuthError('App session is invalid. Reopen the Mini App.'); }
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  if (payload?.iss !== 'moy-ferma-miniapp' || !Number.isInteger(payload.iat) || !Number.isInteger(payload.exp) || payload.exp <= now || payload.iat > now + 60) {
    throw new TelegramAuthError('App session has expired. Reopen the Mini App.');
  }
  const user = payload.user;
  if (!user || !/^\d+$/.test(String(user.id ?? ''))) throw new TelegramAuthError('App session user is invalid.');
  return {
    user: {
      id: String(user.id),
      username: typeof user.username === 'string' ? user.username : null,
      first_name: typeof user.first_name === 'string' ? user.first_name : '',
      last_name: typeof user.last_name === 'string' ? user.last_name : '',
      language_code: typeof user.language_code === 'string' ? user.language_code : null,
      photo_url: typeof user.photo_url === 'string' ? user.photo_url : null,
      auth_type: user.auth_type === 'guest' ? 'guest' : 'telegram',
      guest_id: typeof user.guest_id === 'string' ? user.guest_id : null,
      farm_id: typeof user.farm_id === 'string' ? user.farm_id : null
    },
    issuedAt: payload.iat,
    expiresAt: payload.exp
  };
}

module.exports = { validateInitData, validateTelegramIdToken, createSessionToken, validateSessionToken, TelegramAuthError };
