-- Paykassma multi-device merchant APK presence + secure one-time dashboard handoff.
-- Every installation is a separate device row under its authenticated Merchant account.
CREATE TABLE IF NOT EXISTS sp_merchant_devices (
  merchant_id UUID NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  device_name TEXT NOT NULL DEFAULT '',
  device_model TEXT NOT NULL DEFAULT '',
  app_version TEXT NOT NULL DEFAULT '',
  source_package TEXT,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_ip TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (merchant_id, device_id)
);

ALTER TABLE sp_merchant_devices
  ADD COLUMN IF NOT EXISTS device_name TEXT NOT NULL DEFAULT '';

DO $$
DECLARE old_pk TEXT;
BEGIN
  SELECT conname INTO old_pk
  FROM pg_constraint
  WHERE conrelid='sp_merchant_devices'::regclass AND contype='p';
  IF old_pk IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid='sp_merchant_devices'::regclass
      AND contype='p'
      AND pg_get_constraintdef(oid) LIKE 'PRIMARY KEY (merchant_id, device_id)%'
  ) THEN
    EXECUTE format('ALTER TABLE sp_merchant_devices DROP CONSTRAINT %I', old_pk);
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid='sp_merchant_devices'::regclass
      AND contype='p'
      AND pg_get_constraintdef(oid) LIKE 'PRIMARY KEY (merchant_id, device_id)%'
  ) THEN
    ALTER TABLE sp_merchant_devices ADD CONSTRAINT sp_merchant_devices_pkey PRIMARY KEY (merchant_id, device_id);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS sp_merchant_devices_last_seen_idx
  ON sp_merchant_devices(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS sp_merchant_devices_merchant_seen_idx
  ON sp_merchant_devices(merchant_id,last_seen_at DESC);

CREATE TABLE IF NOT EXISTS sp_app_dashboard_tickets (
  ticket_hash CHAR(64) PRIMARY KEY,
  merchant_id UUID NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sp_app_dashboard_tickets_expiry_idx
  ON sp_app_dashboard_tickets(expires_at);
