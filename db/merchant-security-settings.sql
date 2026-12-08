-- Merchant account preferences and authenticator-based two-step verification.
-- Safe to run repeatedly; existing account, payment and ledger tables are not modified.
CREATE TABLE IF NOT EXISTS sp_merchant_preferences (
  merchant_id uuid PRIMARY KEY REFERENCES sp_users(id) ON DELETE CASCADE,
  language text NOT NULL DEFAULT 'en' CHECK (language IN ('en','hi')),
  timezone text NOT NULL DEFAULT 'Asia/Kolkata' CHECK (timezone IN ('Asia/Kolkata','UTC','Asia/Dubai','Europe/London','America/New_York')),
  theme text NOT NULL DEFAULT 'light' CHECK (theme IN ('light','dark','system')),
  tooltips_enabled boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sp_merchant_2fa (
  merchant_id uuid PRIMARY KEY REFERENCES sp_users(id) ON DELETE CASCADE,
  secret_enc text,
  pending_secret_enc text,
  pending_expires_at timestamptz,
  enabled_at timestamptz,
  recovery_hashes jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(recovery_hashes)='array'),
  failed_attempts integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_totp_step bigint,
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE sp_merchant_2fa ADD COLUMN IF NOT EXISTS last_totp_step bigint;
