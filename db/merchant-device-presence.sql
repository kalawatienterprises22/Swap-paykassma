-- Paykassma multi-device Merchant APK presence monitoring.
-- Every installation is a separate device row under the same Merchant ID.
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
ALTER TABLE sp_merchant_devices ADD COLUMN IF NOT EXISTS device_name TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS sp_merchant_devices_last_seen_idx ON sp_merchant_devices(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS sp_merchant_devices_merchant_seen_idx ON sp_merchant_devices(merchant_id,last_seen_at DESC);
