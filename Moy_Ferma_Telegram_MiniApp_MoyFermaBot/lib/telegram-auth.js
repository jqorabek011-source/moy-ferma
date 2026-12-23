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
function validateTelegramLogin(data, botToken, options = {}) {
  if (!botToken) throw new Error('BOT_TOKEN is not configured');
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new TelegramAuthError('Telegram login data is missing.');
  }
  const suppliedHash = String(data.hash || '');
  if (!/^[a-f0-9]{64}$/i.test(suppliedHash)) throw new TelegramAuthError('Telegram login signature is missing.');
  const authDate = Number(data.auth_date);
  if (!Number.isInteger(authDate) || authDate <= 0) throw new TelegramAuthError('Telegram login date is missing.');
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  const maxAge = Number(options.maxAgeSeconds ?? process.env.MAX_WEB_LOGIN_AGE_SECONDS ?? 86400);
  if (authDate > now + 60 || now - authDate > maxAge) throw new TelegramAuthError('Telegram login has expired. Please sign in again.');
  const allowed = ['id', 'first_name', 'last_name', 'username', 'photo_url', 'auth_date'];
  const entries = allowed.filter(key => data[key] !== undefined && data[key] !== null)
    .map(key => [key, String(data[key])]);
  const dataCheckString = entries.sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`).join('\n');
  const secretKey = crypto.createHash('sha256').update(botToken).digest();
  const calculated = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest();
  const received = Buffer.from(suppliedHash, 'hex');
  if (received.length !== calculated.length || !crypto.timingSafeEqual(received, calculated)) {
    throw new TelegramAuthError('Telegram login signature is invalid.');
  }
  if (!/^\d+$/.test(String(data.id || ''))) throw new TelegramAuthError('A Telegram user account is required.');
  return {
    id: String(data.id),
    username: typeof data.username === 'string' ? data.username : null,
    first_name: typeof data.first_name === 'string' ? data.first_name : '',
    last_name: typeof data.last_name === 'string' ? data.last_name : '',
    language_code: null,
    photo_url: typeof data.photo_url === 'string' ? data.photo_url : null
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
      photo_url: typeof user.photo_url === 'string' ? user.photo_url : null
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
      photo_url: typeof user.photo_url === 'string' ? user.photo_url : null
    },
    issuedAt: payload.iat,
    expiresAt: payload.exp
  };
}

module.exports = { validateInitData, validateTelegramLogin, createSessionToken, validateSessionToken, TelegramAuthError };
