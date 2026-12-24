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

CREATE TABLE IF NOT EXISTS farms (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS farm_members (
  farm_id UUID NOT NULL REFERENCES farms(id) ON DELETE CASCADE,
  user_key TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner','admin','member','seller','service_provider')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (farm_id, user_key)
);

CREATE INDEX IF NOT EXISTS farm_members_user_idx ON farm_members(user_key, created_at DESC);

CREATE TABLE IF NOT EXISTS user_roles (
  user_key TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('buyer','seller','service_provider')),
  profile JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_key, role)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  event_key TEXT UNIQUE,
  farm_id UUID,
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

CREATE TABLE IF NOT EXISTS app_records (
  farm_id UUID NOT NULL DEFAULT '11111111-1111-4111-8111-111111111111',
  collection TEXT NOT NULL,
  record_id TEXT NOT NULL,
  data JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by BIGINT,
  PRIMARY KEY (farm_id, collection, record_id)
);

-- Upgrade databases created by the first single-farm version without deleting records.
ALTER TABLE app_records ADD COLUMN IF NOT EXISTS farm_id UUID;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS farm_id UUID;

-- The first farm keeps every record from the previous version. The most recently active
-- Telegram account is its initial owner; later visitors receive separate farms.
DO $$
DECLARE
  v_legacy_farm_id UUID := '11111111-1111-4111-8111-111111111111';
  v_owner_key TEXT;
  v_created BOOLEAN;
BEGIN
  SELECT 'telegram:' || telegram_id::text
    INTO v_owner_key
    FROM app_users
    ORDER BY last_seen_at DESC NULLS LAST, first_seen_at ASC
    LIMIT 1;

  IF v_owner_key IS NULL THEN
    v_owner_key := 'system:legacy';
  END IF;

  INSERT INTO farms(id, name, owner_key, created_by)
  VALUES(v_legacy_farm_id, 'Мой Ферма — аввалги ферма', v_owner_key, v_owner_key)
  ON CONFLICT(id) DO NOTHING;
  v_created := FOUND;

  -- FOUND is true only when the farm was created just now. Without this check every
  -- restart would make the most recently active visitor a co-owner of this farm.
  IF v_created AND v_owner_key <> 'system:legacy' THEN
    INSERT INTO farm_members(farm_id, user_key, role)
    VALUES(v_legacy_farm_id, v_owner_key, 'owner')
    ON CONFLICT(farm_id, user_key) DO NOTHING;

    INSERT INTO user_roles(user_key, role)
    VALUES(v_owner_key, 'buyer')
    ON CONFLICT(user_key, role) DO NOTHING;
  END IF;

  -- One-time upgrade of old history. Running this on every restart would move events
  -- with an unknown farm (for example restored logins) into the legacy farm.
  IF v_created THEN
    UPDATE audit_log SET farm_id = v_legacy_farm_id WHERE farm_id IS NULL;
  END IF;

  UPDATE app_records SET farm_id = v_legacy_farm_id WHERE farm_id IS NULL;
END $$;

ALTER TABLE app_records
  ALTER COLUMN farm_id SET DEFAULT '11111111-1111-4111-8111-111111111111',
  ALTER COLUMN farm_id SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'app_records'::regclass
      AND conname = 'app_records_pkey'
      AND pg_get_constraintdef(oid) = 'PRIMARY KEY (farm_id, collection, record_id)'
  ) THEN
    ALTER TABLE app_records DROP CONSTRAINT IF EXISTS app_records_pkey;
    ALTER TABLE app_records
      ADD CONSTRAINT app_records_pkey PRIMARY KEY (farm_id, collection, record_id);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS app_records_farm_collection_idx ON app_records(farm_id, collection);
CREATE INDEX IF NOT EXISTS app_records_collection_idx ON app_records(collection);

ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS actor_guest_id TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS farm_id UUID;

CREATE INDEX IF NOT EXISTS audit_log_farm_created_idx ON audit_log(farm_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_guest_idx ON audit_log(actor_guest_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_created_at_idx ON audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_actor_idx ON audit_log(actor_id, created_at DESC);
