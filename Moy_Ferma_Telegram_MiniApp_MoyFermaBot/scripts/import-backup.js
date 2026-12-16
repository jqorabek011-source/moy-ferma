'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

async function main() {
  const file = process.argv[2];
  const replace = process.argv.includes('--replace');
  if (!file) throw new Error('Usage: node scripts/import-backup.js /path/to/backup.json [--replace]');
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
  const backup = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8'));
  const collections = ['animals', 'feeds', 'expenses', 'treatments', 'vitamins'];
  for (const key of collections) if (!Array.isArray(backup[key])) throw new Error(`Backup has no valid ${key} array.`);

  const local = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false } });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const count = await client.query('SELECT COUNT(*)::int AS count FROM app_records');
    if (count.rows[0].count > 0 && !replace) throw new Error('Database is not empty. Pass --replace only after taking a backup.');
    if (replace) await client.query('DELETE FROM app_records');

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
      `INSERT INTO audit_log(action,collection,record_id,actor_name,after_data,changed_fields)
       VALUES('backup_import','system','json-backup','Захира нусхасини импорт қилиш',$1::jsonb,'[]'::jsonb)`,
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
