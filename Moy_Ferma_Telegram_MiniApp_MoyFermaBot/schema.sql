CREATE TABLE IF NOT EXISTS app_users (
  telegram_id BIGINT PRIMARY KEY,
  username TEXT,
  first_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL DEFAULT '',
  language_code TEXT,
  photo_url TEXT,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app_records (
  collection TEXT NOT NULL,
  record_id TEXT NOT NULL,
  data JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by BIGINT,
  PRIMARY KEY (collection, record_id)
);

CREATE INDEX IF NOT EXISTS app_records_collection_idx ON app_records(collection);

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  event_key TEXT UNIQUE,
  action TEXT NOT NULL,
  collection TEXT,
  record_id TEXT,
  actor_id BIGINT,
  actor_username TEXT,
  actor_guest_id TEXT,
  actor_name TEXT,
  before_data JSONB,
  after_data JSONB,
  changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS actor_guest_id TEXT;
CREATE INDEX IF NOT EXISTS audit_log_guest_idx ON audit_log(actor_guest_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_created_at_idx ON audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_actor_idx ON audit_log(actor_id, created_at DESC);
