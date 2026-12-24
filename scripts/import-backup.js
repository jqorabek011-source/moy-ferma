'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

// Photos are not part of the JSON snapshot. Recover them from the seed file when it has them.
function seedPhotos() {
  const file = path.join(__dirname, '..', 'data', 'initial-backup.json');
  if (!fs.existsSync(file)) return new Map();
  const seed = JSON.parse(fs.readFileSync(file, 'utf8'));
  return new Map((seed.animals || []).filter(a => a.photo).map(a => [String(a.id), a.photo]));
}

async function restoreSnapshot(client, backup, allowMissingPhotos) {
  for (const key of ['farms', 'farm_members', 'user_roles', 'app_users', 'audit_log']) {
    if (!Array.isArray(backup[key])) throw new Error(`Backup has no valid ${key} array.`);
  }
  for (const f of backup.farms) {
    await client.query(
      `INSERT INTO farms(id,name,owner_key,created_by,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6)
       ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, owner_key=EXCLUDED.owner_key,
        created_by=EXCLUDED.created_by, created_at=EXCLUDED.created_at, updated_at=EXCLUDED.updated_at`,
      [f.id, f.name, f.owner_key, f.created_by, f.created_at, f.updated_at]
    );
  }
  for (const m of backup.farm_members) {
    await client.query(
      'INSERT INTO farm_members(farm_id,user_key,role,created_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
      [m.farm_id, m.user_key, m.role, m.created_at]
    );
  }
  for (const r of backup.user_roles) {
    await client.query(
      `INSERT INTO user_roles(user_key,role,profile,created_at,updated_at)
       VALUES($1,$2,$3::jsonb,COALESCE($4,NOW()),COALESCE($5,NOW())) ON CONFLICT DO NOTHING`,
      [r.user_key, r.role, JSON.stringify(r.profile || {}), r.created_at || null, r.updated_at || null]
    );
  }
  for (const u of backup.app_users) {
    await client.query(
      `INSERT INTO app_users(telegram_id,username,first_name,last_name,language_code,first_seen_at,last_seen_at,photo_url)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
      [u.telegram_id, u.username, u.first_name || '', u.last_name || '', u.language_code, u.first_seen_at, u.last_seen_at, u.photo_url || null]
    );
  }

  const photos = seedPhotos();
  const missing = [];
  for (const r of backup.app_records) {
    const data = { ...r.data };
    if (r.photo_saved_in_database && !data.photo) {
      if (photos.has(r.record_id)) data.photo = photos.get(r.record_id);
      else missing.push(r.record_id);
    }
    await client.query(
      'INSERT INTO app_records(farm_id,collection,record_id,data,created_at,updated_at) VALUES($1,$2,$3,$4::jsonb,$5,$6)',
      [r.farm_id, r.collection, r.record_id, JSON.stringify(data), r.created_at, r.updated_at]
    );
  }
  // Throwing rolls the transaction back, so --replace cannot destroy the current photos.
  if (missing.length && !allowMissingPhotos) {
    throw new Error(`No photo available for: ${missing.join(', ')}. Nothing was imported. Pass --allow-missing-photos to import without them.`);
  }
  if (missing.length) console.warn(`WARNING: imported without photos: ${missing.join(', ')}`);

  // Keep existing history on --replace instead of duplicating it.
  const history = await client.query('SELECT 1 FROM audit_log LIMIT 1');
  if (history.rowCount) return;
  for (const e of backup.audit_log) {
    await client.query(
      `INSERT INTO audit_log(event_key,farm_id,action,collection,record_id,actor_id,actor_username,
        actor_guest_id,actor_name,before_data,after_data,changed_fields,created_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13)
       ON CONFLICT (event_key) DO NOTHING`,
      [e.event_key || null, auditFarm(backup, e), e.action, e.collection || null, e.record_id || null,
        e.actor_id || null, e.actor_username || null, e.actor_guest_id || null, e.actor_name || null,
        e.before_data ? JSON.stringify(e.before_data) : null, e.after_data ? JSON.stringify(e.after_data) : null,
        JSON.stringify(e.changed_fields || []), e.created_at]
    );
  }
}

// New exports carry farm_id. Older ones do not, so infer it only when there is exactly one answer.
function auditFarm(backup, e) {
  if (e.farm_id !== undefined) return e.farm_id;
  const only = rows => {
    const ids = [...new Set(rows.map(row => row.farm_id))];
    return ids.length === 1 ? ids[0] : null;
  };
  if (e.record_id) return only(backup.app_records.filter(r => r.collection === e.collection && r.record_id === e.record_id));
  const user = e.actor_username && backup.app_users.find(u => u.username === e.actor_username);
  const key = e.actor_guest_id ? `guest:${e.actor_guest_id}` : user ? `telegram:${user.telegram_id}` : null;
  return only(backup.farm_members.filter(m => m.user_key === key));
}

async function main() {
  const file = process.argv[2];
  const replace = process.argv.includes('--replace');
  if (!file) throw new Error('Usage: node scripts/import-backup.js /path/to/backup.json [--replace] [--allow-missing-photos]');
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
  const backup = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8'));
  const collections = ['animals', 'feeds', 'expenses', 'treatments', 'vitamins'];
  const snapshot = Array.isArray(backup.app_records);
  if (!snapshot) {
    for (const key of collections) if (!Array.isArray(backup[key])) throw new Error(`Backup has no valid ${key} array.`);
  }

  const local = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false } });
  const client = await pool.connect();
  try {
    if (snapshot) await client.query(fs.readFileSync(path.join(__dirname, '..', 'schema.sql'), 'utf8'));
    await client.query('BEGIN');
    const count = await client.query('SELECT COUNT(*)::int AS count FROM app_records');
    if (count.rows[0].count > 0 && !replace) throw new Error('Database is not empty. Pass --replace only after taking a backup.');
    // Replace only the farms that are in the backup; farms created later are left alone.
    const farmIds = snapshot
      ? [...new Set([...backup.farms.map(f => f.id), ...backup.app_records.map(r => r.farm_id)])]
      : ['11111111-1111-4111-8111-111111111111'];
    if (replace) await client.query('DELETE FROM app_records WHERE farm_id = ANY($1::uuid[])', [farmIds]);

    if (snapshot) {
      await restoreSnapshot(client, backup, process.argv.includes('--allow-missing-photos'));
      await client.query('COMMIT');
      console.log(`Imported snapshot: farms=${backup.farms.length}, records=${backup.app_records.length}`);
      return;
    }

    const insert = async (collection, recordId, data) => {
      await client.query(
        'INSERT INTO app_records(collection,record_id,data) VALUES($1,$2,$3::jsonb)',
        [collection, recordId, JSON.stringify(data)]
      );
    };
    for (const collection of collections) {
      for (const record of backup[collection]) {
        if (!record || typeof record !== 'object' || !record.id) throw new Error(`A record in ${collection} has no id.`);
        const data = { ...record }; delete data.id;
        await insert(collection, String(record.id), data);
      }
    }
    await insert('settings', 'main', backup.settings && typeof backup.settings === 'object' ? backup.settings : {});
    await client.query(
      `INSERT INTO audit_log(farm_id,action,collection,record_id,actor_name,after_data,changed_fields)
       VALUES('11111111-1111-4111-8111-111111111111','backup_import','system','json-backup','Захира нусхасини импорт қилиш',$1::jsonb,'[]'::jsonb)`,
      [JSON.stringify({ imported_at: new Date().toISOString(), file: path.basename(file), replace })]
    );
    await client.query('COMMIT');
    console.log(`Imported backup: ${collections.map(k => `${k}=${backup[k].length}`).join(', ')}`);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch(error => { console.error(error.message); process.exit(1); });
