'use strict';

const express = require('express');
const helmet = require('helmet');
const { Pool } = require('pg');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { validateInitData, validateTelegramIdToken, createSessionToken, validateSessionToken, TelegramAuthError } = require('./lib/telegram-auth');

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 3000);
const BOT_TOKEN = process.env.BOT_TOKEN || '';
const SESSION_SECRET = process.env.SESSION_SECRET || (process.env.NODE_ENV === 'production' ? '' : BOT_TOKEN);
const SESSION_TTL_SECONDS = Number(process.env.SESSION_TTL_SECONDS || 7 * 86400);
const TELEGRAM_LOGIN_CLIENT_ID = process.env.TELEGRAM_LOGIN_CLIENT_ID || '';
const LEGACY_FARM_ID = '11111111-1111-4111-8111-111111111111';
const ALLOWED_COLLECTIONS = new Set(['animals', 'feeds', 'expenses', 'treatments', 'vitamins']);

if (!BOT_TOKEN && process.env.NODE_ENV === 'production') {
  throw new Error('BOT_TOKEN is required in production. Create a bot with @BotFather and set BOT_TOKEN.');
}
if (!SESSION_SECRET && process.env.NODE_ENV === 'production') {
  throw new Error('SESSION_SECRET is required in production. Set a strong random secret in the hosting dashboard.');
}
if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required.');
}

const dbIsLocal = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'disable' || dbIsLocal ? false : { rejectUnauthorized: false },
  max: Number(process.env.PG_POOL_SIZE || 10),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false, crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' } }));
app.use((req, res, next) => {
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // Minimal policy that does not depend on which scripts the frontend loads.
  res.setHeader('Content-Security-Policy', "object-src 'none'; base-uri 'self'");
  res.setHeader('Cache-Control', req.path.startsWith('/api/') ? 'no-store' : 'public, max-age=300');
  next();
});
app.use(express.json({ limit: '15mb', strict: true }));

// Lightweight in-process abuse guard. This is not an access-control system; Telegram signature validation is.
const requestBuckets = new Map();
app.use('/api', (req, res, next) => {
  const now = Date.now();
  const key = req.ip || req.socket.remoteAddress || 'unknown';
  const current = requestBuckets.get(key) || { start: now, count: 0 };
  if (now - current.start > 60_000) { current.start = now; current.count = 0; }
  current.count += 1;
  requestBuckets.set(key, current);
  if (current.count > 1800) return res.status(429).json({ error: 'Too many requests. Please retry shortly.' });
  if (requestBuckets.size > 5000) {
    for (const [bucketKey, bucket] of requestBuckets) if (now - bucket.start > 120_000) requestBuckets.delete(bucketKey);
  }
  next();
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function safeId(value) {
  return typeof value === 'string' && /^[a-zA-Z0-9._-]{1,120}$/.test(value);
}
function actorName(user) {
  if (user.auth_type === 'guest') return `Веб фойдаланувчиси · ${String(user.guest_id || '').slice(0, 8)}`;
  return [user.first_name, user.last_name].filter(Boolean).join(' ').trim() || user.username || `Telegram ${user.id}`;
}
function auditSnapshot(data) {
  if (!isPlainObject(data)) return data ?? null;
  const snapshot = { ...data };
  if (Object.prototype.hasOwnProperty.call(snapshot, 'photo')) {
    snapshot.photo = snapshot.photo ? '[расм бор]' : null;
  }
  return snapshot;
}

function changesBetween(beforeData, afterData) {
  const before = beforeData || {};
  const after = afterData || {};
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changes = [];
  for (const key of keys) {
    if (key === 'photo') {
      const a = before[key], b = after[key];
      if (a !== b) changes.push({ field: key, old: a ? '[расм бор]' : null, new: b ? '[расм бор]' : null });
      continue;
    }
    const a = JSON.stringify(before[key] === undefined ? null : before[key]);
    const b = JSON.stringify(after[key] === undefined ? null : after[key]);
    if (a !== b) changes.push({ field: key, old: before[key] === undefined ? null : before[key], new: after[key] === undefined ? null : after[key] });
  }
  return changes;
}

async function logEvent(client, actor, event) {
  const name = actor ? actorName(actor) : 'Тизим';
  await client.query(
    `INSERT INTO audit_log
      (event_key, farm_id, action, collection, record_id, actor_id, actor_username, actor_guest_id, actor_name, before_data, after_data, changed_fields)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb)
     ON CONFLICT (event_key) DO NOTHING`,
    [
      event.eventKey || null,
      event.farmId || (actor && actor.farm_id) || null,
      event.action,
      event.collection || null,
      event.recordId || null,
      actor ? actor.id : null,
      actor ? actor.username : null,
      event.actorGuestId || (actor && actor.auth_type === 'guest' ? actor.guest_id : null),
      name,
      event.beforeData === undefined || event.beforeData === null ? null : JSON.stringify(auditSnapshot(event.beforeData)),
      event.afterData === undefined || event.afterData === null ? null : JSON.stringify(auditSnapshot(event.afterData)),
      JSON.stringify(event.changedFields || changesBetween(event.beforeData, event.afterData))
    ]
  );
}

function telegramAuth(req, res, next) {
  try {
    const initData = req.get('X-Telegram-Init-Data') || '';
    const result = validateInitData(initData, BOT_TOKEN, {
      maxAgeSeconds: Number(process.env.MAX_INIT_DATA_AGE_SECONDS || 86400)
    });
    req.telegram = result.user;
    req.telegramAuthDate = result.authDate;
    next();
  } catch (error) {
    const status = error instanceof TelegramAuthError ? error.status : 500;
    res.status(status).json({ error: status === 500 ? 'Server authorization configuration error.' : error.message });
  }
}

async function sessionAuth(req, res, next) {
  try {
    const header = req.get('Authorization') || '';
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) throw new TelegramAuthError('App session is missing. Reopen the Mini App.');
    const result = validateSessionToken(match[1], SESSION_SECRET);
    const farm = await ensureFarmForUser(result.user, result.user.farm_id);
    req.telegram = { ...result.user, farm_id: farm.id, farm_name: farm.name };
    req.farmId = farm.id;
    req.farmRole = farm.role;
    next();
  } catch (error) {
    const status = error instanceof TelegramAuthError ? error.status : Number(error.status || 500);
    if (status >= 500) console.error('Session/farm resolution error:', error.message);
    res.status(status).json({ error: status === 500 ? 'Server session configuration error.' : error.message });
  }
}

function canWrite(req, res, next) {
  if (['owner', 'admin', 'member'].includes(req.farmRole)) return next();
  res.status(403).json({ error: 'Бу фермага ўзгартириш киритиш ҳуқуқингиз йўқ.' });
}

async function withTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

function userKey(user) {
  if (user?.auth_type === 'guest' && user.guest_id) return `guest:${user.guest_id}`;
  return `telegram:${String(user?.id || '')}`;
}

async function ensureFarmForUser(user, preferredFarmId = null) {
  const key = userKey(user);
  return withTransaction(async client => {
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [key]);
    let result = null;
    if (preferredFarmId) {
      result = await client.query(
        `SELECT f.id, f.name, fm.role
         FROM farm_members fm JOIN farms f ON f.id=fm.farm_id
         WHERE fm.user_key=$1 AND f.id=$2 LIMIT 1`, [key, preferredFarmId]
      );
    }
    if (!result?.rowCount) {
      result = await client.query(
        `SELECT f.id, f.name, fm.role
         FROM farm_members fm JOIN farms f ON f.id=fm.farm_id
         WHERE fm.user_key=$1
         ORDER BY fm.created_at DESC LIMIT 1`, [key]
      );
    }
    if (result.rowCount) {
      await client.query(
        `INSERT INTO user_roles(user_key,role) VALUES($1,'buyer') ON CONFLICT(user_key,role) DO NOTHING`,
        [key]
      );
      return result.rows[0];
    }

    const id = crypto.randomUUID();
    const firstName = [user?.first_name, user?.last_name].filter(Boolean).join(' ').trim();
    const name = firstName ? `${firstName} фермаси` : 'Менинг фермам';
    await client.query('INSERT INTO farms(id,name,owner_key,created_by) VALUES($1,$2,$3,$3)', [id, name, key]);
    await client.query(
      'INSERT INTO farm_members(farm_id,user_key,role) VALUES($1,$2,$3) ON CONFLICT DO NOTHING',
      [id, key, 'owner']
    );
    await client.query(
      `INSERT INTO user_roles(user_key,role) VALUES($1,'buyer') ON CONFLICT(user_key,role) DO NOTHING`,
      [key]
    );
    return { id, name, role: 'owner' };
  });
}

// Settings alone do not count as data.
async function farmHasRecords(client, farmId) {
  const result = await client.query("SELECT 1 FROM app_records WHERE farm_id=$1 AND collection<>'settings' LIMIT 1", [farmId]);
  return result.rowCount > 0;
}

// The newest membership is the default farm. A guest farm becomes the default only when
// the Telegram account's own farm is empty; otherwise it is added as an older membership.
async function linkGuestFarm(guest, verifiedUser, accountFarm) {
  const key = userKey(verifiedUser);
  return withTransaction(async client => {
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [key]);
    const found = await client.query(
      `SELECT f.id, f.name FROM farm_members fm JOIN farms f ON f.id=fm.farm_id
       WHERE fm.user_key=$1 ORDER BY fm.created_at DESC LIMIT 1`, [userKey(guest)]
    );
    const guestFarm = found.rows[0];
    if (!guestFarm || guestFarm.id === accountFarm.id || !await farmHasRecords(client, guestFarm.id)) return accountFarm;
    const keepOwn = await farmHasRecords(client, accountFarm.id);
    await client.query(
      `INSERT INTO farm_members(farm_id,user_key,role,created_at)
       VALUES($1,$2,'owner', CASE WHEN $4::boolean
         THEN (SELECT created_at - INTERVAL '1 second' FROM farm_members WHERE farm_id=$3 AND user_key=$2)
         ELSE NOW() END)
       ON CONFLICT DO NOTHING`,
      [guestFarm.id, key, accountFarm.id, keepOwn]
    );
    return keepOwn ? accountFarm : guestFarm;
  });
}

async function ensureSchema() {
  const sql = fs.readFileSync(path.join(ROOT, 'schema.sql'), 'utf8');
  await pool.query(sql);
}

async function seedDatabaseIfEmpty() {
  if (String(process.env.AUTO_SEED ?? 'true').toLowerCase() === 'false') return;
  const seedFile = path.resolve(ROOT, process.env.SEED_FILE || './data/initial-backup.json');
  if (!fs.existsSync(seedFile)) return;
  const backup = JSON.parse(fs.readFileSync(seedFile, 'utf8'));
  const collections = ['animals', 'feeds', 'expenses', 'treatments', 'vitamins'];
  await withTransaction(async client => {
    // Serialize first-launch seeding when the service is scaled to multiple instances.
    await client.query("SELECT pg_advisory_xact_lock(hashtext('moy-ferma-initial-seed'))");
    const count = await client.query('SELECT COUNT(*)::int AS count FROM app_records');
    if (count.rows[0].count > 0) return;

    for (const collection of collections) {
      for (const record of Array.isArray(backup[collection]) ? backup[collection] : []) {
        const id = String(record.id || crypto.randomUUID());
        const data = { ...record };
        delete data.id;
        await client.query(
          'INSERT INTO app_records(collection, record_id, data) VALUES($1,$2,$3::jsonb) ON CONFLICT DO NOTHING',
          [collection, id, JSON.stringify(data)]
        );
        await logEvent(client, null, {
          farmId: LEGACY_FARM_ID,
          action: 'seed', collection, recordId: id, beforeData: null, afterData: data,
          changedFields: Object.keys(data).map(field => ({ field, old: null, new: field === 'photo' ? '[расм бор]' : data[field] }))
        });
      }
    }
    const settings = isPlainObject(backup.settings) ? backup.settings : {};
    await client.query(
      `INSERT INTO app_records(collection, record_id, data) VALUES('settings','main',$1::jsonb)
       ON CONFLICT (farm_id, collection, record_id) DO NOTHING`, [JSON.stringify(settings)]
    );
    await logEvent(client, null, { farmId: LEGACY_FARM_ID, action: 'seed', collection: 'settings', recordId: 'main', beforeData: null, afterData: settings });
  });
}

// On a fresh database the seeded farm has no member. Only the configured owner may claim it.
async function assignLegacyOwner() {
  const ownerId = String(process.env.OWNER_TELEGRAM_ID || '').trim();
  if (!/^\d+$/.test(ownerId)) return;
  const key = `telegram:${ownerId}`;
  await withTransaction(async client => {
    const farm = await client.query('SELECT id FROM farms WHERE id=$1 FOR UPDATE', [LEGACY_FARM_ID]);
    if (!farm.rowCount) return;
    const members = await client.query('SELECT 1 FROM farm_members WHERE farm_id=$1 LIMIT 1', [LEGACY_FARM_ID]);
    if (members.rowCount) return;
    await client.query("INSERT INTO farm_members(farm_id,user_key,role) VALUES($1,$2,'owner')", [LEGACY_FARM_ID, key]);
    await client.query('UPDATE farms SET owner_key=$2, created_by=$2, updated_at=NOW() WHERE id=$1', [LEGACY_FARM_ID, key]);
    await client.query("INSERT INTO user_roles(user_key,role) VALUES($1,'buyer') ON CONFLICT(user_key,role) DO NOTHING", [key]);
  });
}

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', app: 'moy-ferma-telegram-miniapp' });
  } catch {
    res.status(503).json({ status: 'database_unavailable' });
  }
});


 // Website login: verify Telegram's signed Login Widget payload before issuing the shared app session.
const webLoginNonces = new Map();
app.get('/api/telegram-login-config', (req, res) => {
  if (!TELEGRAM_LOGIN_CLIENT_ID) return res.status(503).json({ error: 'Telegram сайтига кириш ҳали созланмаган.' });
  const now = Date.now();
  for (const [value, expiry] of webLoginNonces) if (expiry <= now) webLoginNonces.delete(value);
  const nonce = crypto.randomBytes(32).toString('base64url');
  webLoginNonces.set(nonce, now + 10 * 60 * 1000);
  res.json({ clientId: TELEGRAM_LOGIN_CLIENT_ID, nonce });
});

app.post('/api/telegram-login-session', async (req, res, next) => {
  try {
    if (!TELEGRAM_LOGIN_CLIENT_ID) return res.status(503).json({ error: 'Telegram сайтига кириш ҳали созланмаган.' });
    const nonce = String(req.body?.nonce || '');
    const expiresAt = webLoginNonces.get(nonce);
    if (!nonce || !expiresAt || expiresAt <= Date.now()) {
      return res.status(401).json({ error: 'Кириш тасдиғи муддати ўтган. Қайта уриниб кўринг.' });
    }
    webLoginNonces.delete(nonce);
    const verifiedUser = await validateTelegramIdToken(req.body?.id_token, {
      clientId: TELEGRAM_LOGIN_CLIENT_ID,
      nonce
    });
    const accountFarm = await ensureFarmForUser(verifiedUser);
    let activeFarm = accountFarm;
    let previousGuest = null;
    const authorization = req.get('Authorization') || '';
    if (authorization) {
      const match = authorization.match(/^Bearer\s+(.+)$/i);
      if (match) {
        // An expired or invalid old session must not block a verified Telegram login.
        let prior = null;
        try { prior = validateSessionToken(match[1], SESSION_SECRET).user; }
        catch (error) { if (!(error instanceof TelegramAuthError)) throw error; }
        if (prior?.auth_type === 'guest' && prior.guest_id) {
          previousGuest = prior;
          activeFarm = await linkGuestFarm(prior, verifiedUser, accountFarm);
        }
      }
    }
    const user = { ...verifiedUser, farm_id: activeFarm.id, farm_name: activeFarm.name };
    await withTransaction(async client => {
      await client.query(
        `INSERT INTO app_users(telegram_id, username, first_name, last_name, language_code, photo_url, last_seen_at)
         VALUES($1,$2,$3,$4,$5,$6,NOW())
         ON CONFLICT(telegram_id) DO UPDATE SET username=EXCLUDED.username, first_name=EXCLUDED.first_name,
          last_name=EXCLUDED.last_name, language_code=EXCLUDED.language_code, photo_url=EXCLUDED.photo_url, last_seen_at=NOW()`,
        [user.id, user.username, user.first_name, user.last_name, user.language_code, user.photo_url]
      );
      await logEvent(client, user, {
        eventKey: `website-login:${user.id}:${Date.now()}`,
        farmId: activeFarm.id,
        action: previousGuest ? 'telegram_link' : 'login',
        collection: null, recordId: null,
        actorGuestId: previousGuest ? previousGuest.guest_id : null,
        beforeData: previousGuest ? { auth_type: 'guest', guest_id: previousGuest.guest_id } : null,
        afterData: {
          first_name: user.first_name, last_name: user.last_name, username: user.username,
          source: 'website', linked_guest_id: previousGuest?.guest_id || null
        }
      });
    });
    const session = createSessionToken(user, SESSION_SECRET, { ttlSeconds: SESSION_TTL_SECONDS });
    res.json({ authenticated: true, user, sessionToken: session.token, expiresAt: session.expiresAt });
  } catch (error) {
    const status = Number(error.status || (error instanceof TelegramAuthError ? error.status : 500));
    res.status(status).json({ error: status >= 500 ? 'Telegram орқали киришда сервер хатолиги.' : error.message });
  }
});

// A valid Telegram session is recorded once for each fresh initData auth_date.
app.post('/api/session', telegramAuth, async (req, res, next) => {
  try {
    const verifiedUser = req.telegram;
    const farm = await ensureFarmForUser(verifiedUser, verifiedUser.farm_id);
    const user = { ...verifiedUser, farm_id: farm.id, farm_name: farm.name };
    await withTransaction(async client => {
      await client.query(
        `INSERT INTO app_users(telegram_id, username, first_name, last_name, language_code, photo_url, last_seen_at)
         VALUES($1,$2,$3,$4,$5,$6,NOW())
         ON CONFLICT(telegram_id) DO UPDATE SET username=EXCLUDED.username, first_name=EXCLUDED.first_name,
          last_name=EXCLUDED.last_name, language_code=EXCLUDED.language_code, photo_url=EXCLUDED.photo_url, last_seen_at=NOW()`,
        [user.id, user.username, user.first_name, user.last_name, user.language_code, user.photo_url]
      );
      await logEvent(client, user, {
        eventKey: `login:${user.id}:${req.telegramAuthDate}`,
        farmId: farm.id,
        action: 'login', collection: null, recordId: null, beforeData: null,
        afterData: { first_name: user.first_name, last_name: user.last_name, username: user.username, language_code: user.language_code }
      });
    });
    const session = createSessionToken(user, SESSION_SECRET, { ttlSeconds: SESSION_TTL_SECONDS });
    res.json({ user, authenticated: true, access: 'public-edit', sessionToken: session.token, expiresAt: session.expiresAt });
  } catch (error) { next(error); }
});

app.get('/api/me', sessionAuth, (req, res) => res.json({ user: req.telegram }));

app.get('/api/account', sessionAuth, async (req, res, next) => {
  try {
    const key = userKey(req.telegram);
    const [roles, farms] = await Promise.all([
      pool.query('SELECT role, profile FROM user_roles WHERE user_key=$1 ORDER BY role', [key]),
      pool.query(
        `SELECT f.id, f.name, fm.role
         FROM farm_members fm JOIN farms f ON f.id=fm.farm_id
         WHERE fm.user_key=$1 ORDER BY fm.created_at DESC`, [key]
      )
    ]);
    res.json({ user: req.telegram, roles: roles.rows.map(row => row.role), farms: farms.rows, currentFarmId: req.farmId });
  } catch (error) { next(error); }
});

app.post('/api/account/roles', sessionAuth, async (req, res, next) => {
  try {
    const allowed = new Set(['buyer','seller','service_provider']);
    const role = String(req.body?.role || '');
    const enabled = req.body?.enabled !== false;
    if (!allowed.has(role)) return res.status(400).json({ error: 'Unknown platform role.' });
    const key = userKey(req.telegram);
    if (role === 'buyer' && !enabled) return res.status(400).json({ error: 'Buyer role is required for a farm owner.' });
    if (enabled) {
      await pool.query('INSERT INTO user_roles(user_key,role) VALUES($1,$2) ON CONFLICT(user_key,role) DO NOTHING', [key, role]);
    } else {
      await pool.query('DELETE FROM user_roles WHERE user_key=$1 AND role=$2', [key, role]);
    }
    const result = await pool.query('SELECT role FROM user_roles WHERE user_key=$1 ORDER BY role', [key]);
    res.json({ roles: result.rows.map(row => row.role) });
  } catch (error) { next(error); }
});

// Switch farms. The chosen membership becomes the newest, so it stays the default at next login.
app.post('/api/farms/switch', sessionAuth, async (req, res, next) => {
  try {
    const farmId = String(req.body?.farmId || '');
    if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(farmId)) return res.status(400).json({ error: 'Ферма танланмаган.' });
    const key = userKey(req.telegram);
    const member = await pool.query('UPDATE farm_members SET created_at=NOW() WHERE farm_id=$1 AND user_key=$2', [farmId, key]);
    if (!member.rowCount) return res.status(404).json({ error: 'Ферма топилмади.' });
    const farm = await pool.query('SELECT name FROM farms WHERE id=$1', [farmId]);
    const user = { ...req.telegram, farm_id: farmId, farm_name: farm.rows[0].name };
    const guest = user.auth_type === 'guest';
    const session = createSessionToken(user, SESSION_SECRET, {
      ttlSeconds: guest ? Number(process.env.GUEST_SESSION_TTL_SECONDS || 30 * 86400) : SESSION_TTL_SECONDS
    });
    res.json({ user, sessionToken: session.token, expiresAt: session.expiresAt });
  } catch (error) { next(error); }
});

app.patch('/api/farms/current', sessionAuth, async (req, res, next) => {
  try {
    const name = String(req.body?.name || '').trim();
    if (!name || name.length > 80) return res.status(400).json({ error: 'Ферма номи 1–80 белги бўлиши керак.' });
    const member = await pool.query('SELECT role FROM farm_members WHERE farm_id=$1 AND user_key=$2', [req.farmId, userKey(req.telegram)]);
    if (!member.rowCount || !['owner','admin'].includes(member.rows[0].role)) {
      return res.status(403).json({ error: 'Ферма номини фақат эгаси ўзгартира олади.' });
    }
    await pool.query('UPDATE farms SET name=$2, updated_at=NOW() WHERE id=$1', [req.farmId, name]);
    res.json({ id: req.farmId, name });
  } catch (error) { next(error); }
});



// Direct website access: issue a signed, device-specific guest session without Telegram registration.
const guestBuckets = new Map();
function guestLimit(req, res, next) {
  const now = Date.now();
  const max = Number(process.env.GUEST_SESSIONS_PER_HOUR || 30);
  for (const [ip, bucket] of guestBuckets) if (now - bucket.start > 3_600_000) guestBuckets.delete(ip);
  const bucket = guestBuckets.get(req.ip) || { start: now, count: 0 };
  bucket.count += 1;
  guestBuckets.set(req.ip, bucket);
  if (bucket.count > max) return res.status(429).json({ error: 'Жуда кўп уриниш. Кейинроқ қайта уриниб кўринг.' });
  next();
}

app.post('/api/guest-session', guestLimit, async (req, res, next) => {
  try {
    const guestId = crypto.randomUUID();
    const numericId = (9000000000000000000n + BigInt('0x' + crypto.randomBytes(7).toString('hex'))).toString();
    const verifiedUser = {
      id: numericId, guest_id: guestId, auth_type: 'guest',
      username: null, first_name: 'Веб фойдаланувчи', last_name: '',
      language_code: null, photo_url: null
    };
    const farm = await ensureFarmForUser(verifiedUser);
    const user = { ...verifiedUser, farm_id: farm.id, farm_name: farm.name };
    await withTransaction(async client => {
      await logEvent(client, user, {
        eventKey: `guest-login:${guestId}`,
        farmId: farm.id,
        action: 'guest_login', collection: null, recordId: null,
        beforeData: null,
        afterData: { auth_type: 'guest', guest_id: guestId, source: 'website' }
      });
    });
    const session = createSessionToken(user, SESSION_SECRET, {
      ttlSeconds: Number(process.env.GUEST_SESSION_TTL_SECONDS || 30 * 86400)
    });
    res.json({ authenticated: true, access: 'guest-edit', user, sessionToken: session.token, expiresAt: session.expiresAt });
  } catch (error) { next(error); }
});

app.get('/api/records/:collection', sessionAuth, async (req, res, next) => {
  try {
    const collection = req.params.collection;
    if (!ALLOWED_COLLECTIONS.has(collection)) return res.status(404).json({ error: 'Unknown collection.' });
    const result = await pool.query(
      'SELECT record_id AS id, data FROM app_records WHERE farm_id=$1 AND collection=$2 ORDER BY created_at ASC', [req.farmId, collection]
    );
    res.json(result.rows.map(row => ({ id: row.id, ...row.data })));
  } catch (error) { next(error); }
});

app.post('/api/records/:collection', sessionAuth, canWrite, async (req, res, next) => {
  try {
    const collection = req.params.collection;
    if (!ALLOWED_COLLECTIONS.has(collection)) return res.status(404).json({ error: 'Unknown collection.' });
    if (!isPlainObject(req.body)) return res.status(400).json({ error: 'A JSON object is required.' });
    const id = crypto.randomUUID();
    const data = { ...req.body };
    delete data.id;
    await withTransaction(async client => {
      await client.query(
        'INSERT INTO app_records(farm_id, collection, record_id, data, updated_by) VALUES($1,$2,$3,$4::jsonb,$5)',
        [req.farmId, collection, id, JSON.stringify(data), req.telegram.id]
      );
      await logEvent(client, req.telegram, { action: 'create', collection, recordId: id, beforeData: null, afterData: data });
    });
    res.status(201).json({ id });
  } catch (error) { next(error); }
});

app.put('/api/records/:collection/:id', sessionAuth, canWrite, async (req, res, next) => {
  try {
    const { collection, id } = req.params;
    if (!ALLOWED_COLLECTIONS.has(collection) || !safeId(id)) return res.status(404).json({ error: 'Record not found.' });
    if (!isPlainObject(req.body)) return res.status(400).json({ error: 'A JSON object is required.' });
    const data = { ...req.body };
    delete data.id;
    const outcome = await withTransaction(async client => {
      const prior = await client.query('SELECT data FROM app_records WHERE farm_id=$1 AND collection=$2 AND record_id=$3 FOR UPDATE', [req.farmId, collection, id]);
      const beforeData = prior.rowCount ? prior.rows[0].data : null;
      await client.query(
        `INSERT INTO app_records(farm_id, collection, record_id, data, updated_by) VALUES($1,$2,$3,$4::jsonb,$5)
         ON CONFLICT(farm_id,collection,record_id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW(), updated_by=EXCLUDED.updated_by`,
        [req.farmId, collection, id, JSON.stringify(data), req.telegram.id]
      );
      await logEvent(client, req.telegram, { action: beforeData ? 'update' : 'create', collection, recordId: id, beforeData, afterData: data });
      return beforeData ? 'updated' : 'created';
    });
    res.json({ id, status: outcome });
  } catch (error) { next(error); }
});

app.patch('/api/records/:collection/:id', sessionAuth, canWrite, async (req, res, next) => {
  try {
    const { collection, id } = req.params;
    if (!ALLOWED_COLLECTIONS.has(collection) || !safeId(id)) return res.status(404).json({ error: 'Record not found.' });
    if (!isPlainObject(req.body)) return res.status(400).json({ error: 'A JSON object is required.' });
    await withTransaction(async client => {
      const prior = await client.query('SELECT data FROM app_records WHERE farm_id=$1 AND collection=$2 AND record_id=$3 FOR UPDATE', [req.farmId, collection, id]);
      if (!prior.rowCount) throw Object.assign(new Error('Record not found.'), { status: 404 });
      const beforeData = prior.rows[0].data;
      const afterData = { ...beforeData, ...req.body };
      delete afterData.id;
      await client.query(
        'UPDATE app_records SET data=$4::jsonb, updated_at=NOW(), updated_by=$5 WHERE farm_id=$1 AND collection=$2 AND record_id=$3',
        [req.farmId, collection, id, JSON.stringify(afterData), req.telegram.id]
      );
      await logEvent(client, req.telegram, { action: 'update', collection, recordId: id, beforeData, afterData });
    });
    res.json({ id, status: 'updated' });
  } catch (error) { next(error); }
});

app.delete('/api/records/:collection/:id', sessionAuth, canWrite, async (req, res, next) => {
  try {
    const { collection, id } = req.params;
    if (!ALLOWED_COLLECTIONS.has(collection) || !safeId(id)) return res.status(404).json({ error: 'Record not found.' });
    await withTransaction(async client => {
      const prior = await client.query('SELECT data FROM app_records WHERE farm_id=$1 AND collection=$2 AND record_id=$3 FOR UPDATE', [req.farmId, collection, id]);
      if (!prior.rowCount) return;
      const beforeData = prior.rows[0].data;
      await client.query('DELETE FROM app_records WHERE farm_id=$1 AND collection=$2 AND record_id=$3', [req.farmId, collection, id]);
      await logEvent(client, req.telegram, { action: 'delete', collection, recordId: id, beforeData, afterData: null });
    });
    res.json({ id, status: 'deleted' });
  } catch (error) { next(error); }
});

app.get('/api/settings', sessionAuth, async (req, res, next) => {
  try {
    const result = await pool.query("SELECT data FROM app_records WHERE farm_id=$1 AND collection='settings' AND record_id='main'", [req.farmId]);
    res.json({ exists: !!result.rowCount, data: result.rowCount ? result.rows[0].data : {} });
  } catch (error) { next(error); }
});

app.put('/api/settings', sessionAuth, canWrite, async (req, res, next) => {
  try {
    if (!isPlainObject(req.body)) return res.status(400).json({ error: 'A JSON object is required.' });
    const data = { ...req.body };
    await withTransaction(async client => {
      const prior = await client.query("SELECT data FROM app_records WHERE farm_id=$1 AND collection='settings' AND record_id='main' FOR UPDATE", [req.farmId]);
      const beforeData = prior.rowCount ? prior.rows[0].data : null;
      await client.query(
        `INSERT INTO app_records(farm_id,collection,record_id,data,updated_by) VALUES($1,'settings','main',$2::jsonb,$3)
         ON CONFLICT(farm_id,collection,record_id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW(), updated_by=EXCLUDED.updated_by`,
        [req.farmId, JSON.stringify(data), req.telegram.id]
      );
      await logEvent(client, req.telegram, { action: beforeData ? 'update' : 'create', collection: 'settings', recordId: 'main', beforeData, afterData: data });
    });
    res.json({ status: 'saved' });
  } catch (error) { next(error); }
});

app.get('/api/audit', sessionAuth, async (req, res, next) => {
  try {
    const ownerOnly = String(process.env.AUDIT_READ_OWNER_ONLY || 'false').toLowerCase() === 'true';
    const ownerId = process.env.OWNER_TELEGRAM_ID || '';
    if (ownerOnly && (!ownerId || req.telegram.id !== ownerId)) {
      return res.status(403).json({ error: 'Audit history is available only to the owner.' });
    }
    const requested = Number(req.query.limit || 150);
    const limit = Math.max(1, Math.min(500, Number.isFinite(requested) ? Math.floor(requested) : 150));
    const result = await pool.query(
      `SELECT id, action, collection, record_id, actor_id::text AS actor_id,
              actor_username, actor_guest_id, actor_name, before_data, after_data, changed_fields, created_at
       FROM audit_log WHERE farm_id=$1 ORDER BY id DESC LIMIT $2`, [req.farmId, limit]
    );
    res.json(result.rows);
  } catch (error) { next(error); }
});

app.use('/api', (req, res) => res.status(404).json({ error: 'API route not found.' }));
app.use(express.static(path.join(ROOT, 'public'), { extensions: ['html'], maxAge: '5m' }));
app.get('*', (req, res) => res.sendFile(path.join(ROOT, 'public', 'index.html')));

app.use((error, req, res, next) => {
  console.error('Request error:', error.message);
  if (res.headersSent) return next(error);
  const status = Number(error.status || 500);
  res.status(status).json({ error: status >= 500 ? 'Server error. Please retry.' : error.message });
});

async function start() {
  await ensureSchema();
  await seedDatabaseIfEmpty();
  await assignLegacyOwner();
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Мой Ферма Mini App listening on port ${PORT}`);
  });
  const shutdown = async () => {
    server.close(async () => {
      await pool.end();
      process.exit(0);
    });
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

start().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});
