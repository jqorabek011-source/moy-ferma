'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

const legacyFarmId = '11111111-1111-4111-8111-111111111111';

test('migrates a legacy single-farm database without losing records or history', {
  skip: !process.env.TEST_DATABASE_URL
}, async t => {
  const pool = new Pool({
    connectionString: process.env.TEST_DATABASE_URL,
    ssl: false,
    max: 2
  });
  t.after(async () => pool.end());

  await pool.query(\`
    DROP TABLE IF EXISTS audit_log, app_records, user_roles, farm_members, farms, app_users CASCADE;

    CREATE TABLE app_users (
      telegram_id BIGINT PRIMARY KEY,
      username TEXT,
      first_name TEXT NOT NULL DEFAULT '',
      last_name TEXT NOT NULL DEFAULT '',
      language_code TEXT,
      photo_url TEXT,
      first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE app_records (
      collection TEXT NOT NULL,
      record_id TEXT NOT NULL,
      data JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_by BIGINT,
      PRIMARY KEY (collection, record_id)
    );

    CREATE TABLE audit_log (
      id BIGSERIAL PRIMARY KEY,
      event_key TEXT UNIQUE,
      action TEXT NOT NULL,
      collection TEXT,
      record_id TEXT,
      actor_id BIGINT,
      actor_username TEXT,
      actor_name TEXT,
      before_data JSONB,
      after_data JSONB,
      changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  \`);

  await pool.query(\`
    INSERT INTO app_users(telegram_id, username, first_name, last_name, last_seen_at)
    VALUES
      (640102633, 'main_owner', 'Main', 'Owner', '2026-12-23T11:18:43Z'),
      (824493772, 'older_user', 'Older', 'User', '2026-12-16T12:10:18Z');

    INSERT INTO app_records(collection, record_id, data) VALUES
      ('animals', 'animal-1', '{"name":"Legacy cow"}'),
      ('animals', 'animal-2', '{"name":"Legacy sheep"}'),
      ('feeds', 'feed-1', '{"type":"Hay","kg":20}'),
      ('settings', 'main', '{"plan":12}');

    INSERT INTO audit_log(event_key, action, collection, record_id, actor_id, actor_name) VALUES
      ('old-login', 'login', NULL, NULL, 640102633, 'Main Owner'),
      ('old-animal', 'create', 'animals', 'animal-1', 640102633, 'Main Owner');
  \`);

  const schema = fs.readFileSync(path.join(__dirname, '..', 'schema.sql'), 'utf8');
  await pool.query(schema);

  const data = await pool.query(\`
    SELECT farm_id::text AS farm_id, collection, COUNT(*)::int AS records
    FROM app_records GROUP BY farm_id, collection ORDER BY collection
  \`);
  assert.equal(data.rows.reduce((sum, row) => sum + row.records, 0), 4);
  assert.ok(data.rows.every(row => row.farm_id === legacyFarmId));

  const owner = await pool.query(
    'SELECT owner_key FROM farms WHERE id=$1',
    [legacyFarmId]
  );
  assert.equal(owner.rows[0].owner_key, 'telegram:640102633');

  const membership = await pool.query(
    'SELECT role FROM farm_members WHERE farm_id=$1 AND user_key=$2',
    [legacyFarmId, 'telegram:640102633']
  );
  assert.equal(membership.rows[0].role, 'owner');

  const buyerRole = await pool.query(
    'SELECT role FROM user_roles WHERE user_key=$1',
    ['telegram:640102633']
  );
  assert.equal(buyerRole.rows[0].role, 'buyer');

  const history = await pool.query(
    'SELECT COUNT(*)::int AS count, COUNT(*) FILTER (WHERE farm_id=$1)::int AS scoped FROM audit_log',
    [legacyFarmId]
  );
  assert.equal(history.rows[0].count, 2);
  assert.equal(history.rows[0].scoped, 2);

  const primaryKey = await pool.query(\`
    SELECT pg_get_constraintdef(oid) AS definition
    FROM pg_constraint
    WHERE conrelid='app_records'::regclass AND contype='p'
  \`);
  assert.equal(primaryKey.rows[0].definition, 'PRIMARY KEY (farm_id, collection, record_id)');

  // Schema startup may run repeatedly; a second run must remain safe and preserve data.
  await pool.query(schema);
  const afterSecondRun = await pool.query('SELECT COUNT(*)::int AS count FROM app_records');
  assert.equal(afterSecondRun.rows[0].count, 4);
});
