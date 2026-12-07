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

-- One approved Paykassma payment account is mapped to one phone at a time.
ALTER TABLE sp_merchant_devices
  ADD COLUMN IF NOT EXISTS account_id UUID;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sp_merchant_devices_account_id_fkey' AND conrelid='sp_merchant_devices'::regclass) THEN
    ALTER TABLE sp_merchant_devices ADD CONSTRAINT sp_merchant_devices_account_id_fkey
      FOREIGN KEY (account_id) REFERENCES sp_merchant_accounts(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS sp_merchant_devices_one_phone_per_account_idx
  ON sp_merchant_devices(merchant_id,account_id) WHERE account_id IS NOT NULL;

ALTER TABLE sp_payment_notifications
  ADD COLUMN IF NOT EXISTS device_id TEXT,
  ADD COLUMN IF NOT EXISTS device_name TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS account_id UUID;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sp_payment_notifications_account_id_fkey' AND conrelid='sp_payment_notifications'::regclass) THEN
    ALTER TABLE sp_payment_notifications ADD CONSTRAINT sp_payment_notifications_account_id_fkey
      FOREIGN KEY (account_id) REFERENCES sp_merchant_accounts(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS sp_payment_notifications_account_idx
  ON sp_payment_notifications(merchant_id,account_id,received_at DESC);

ALTER TABLE sp_ledger ADD COLUMN IF NOT EXISTS account_id UUID;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sp_ledger_account_id_fkey' AND conrelid='sp_ledger'::regclass) THEN
    ALTER TABLE sp_ledger ADD CONSTRAINT sp_ledger_account_id_fkey
      FOREIGN KEY (account_id) REFERENCES sp_merchant_accounts(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS sp_ledger_merchant_account_created_idx
  ON sp_ledger(merchant_id,account_id,created_at DESC);
