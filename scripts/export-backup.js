'use strict';

// Full logical backup, including photos and audit history.
// Usage: DATABASE_URL=... node scripts/export-backup.js backup.json
const fs = require('node:fs');
const { Pool } = require('pg');

const TABLES = {
  farms: 'SELECT * FROM farms ORDER BY created_at',
  farm_members: 'SELECT * FROM farm_members ORDER BY created_at',
  user_roles: 'SELECT * FROM user_roles',
  app_users: 'SELECT * FROM app_users',
  app_records: 'SELECT * FROM app_records ORDER BY created_at',
  audit_log: 'SELECT * FROM audit_log ORDER BY id'
};

async function main() {
  const file = process.argv[2];
  if (!file) throw new Error('Usage: node scripts/export-backup.js /path/to/backup.json');
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
  const local = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false } });
  try {
    const client = await pool.connect();
    const backup = { exported_at: new Date().toISOString() };
    try {
      // One consistent snapshot across all tables.
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      for (const [name, sql] of Object.entries(TABLES)) backup[name] = (await client.query(sql)).rows;
      await client.query('COMMIT');
    } finally {
      client.release();
    }
    // The file holds personal data: owner-only permissions, never overwrite.
    fs.writeFileSync(file, JSON.stringify(backup), { mode: 0o600, flag: 'wx' });
    console.log(Object.keys(TABLES).map(k => `${k}=${backup[k].length}`).join(', '));
  } finally {
    await pool.end();
  }
}

main().catch(error => { console.error(error.message); process.exit(1); });
