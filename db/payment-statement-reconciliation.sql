-- Admin-only payment statement import and reconciliation (Preview first).
CREATE TABLE IF NOT EXISTS sp_payment_statement_uploads (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
  account_id UUID NOT NULL REFERENCES sp_merchant_accounts(id) ON DELETE CASCADE,
  uploaded_by UUID NOT NULL REFERENCES sp_users(id),
  file_name TEXT NOT NULL DEFAULT '',
  row_count INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sp_payment_statement_rows (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  upload_id UUID NOT NULL REFERENCES sp_payment_statement_uploads(id) ON DELETE CASCADE,
  merchant_id UUID NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
  account_id UUID NOT NULL REFERENCES sp_merchant_accounts(id) ON DELETE CASCADE,
  transaction_reference TEXT,
  amount_inr NUMERIC(20,2) NOT NULL CHECK (amount_inr > 0),
  direction TEXT NOT NULL CHECK (direction IN ('CREDIT','DEBIT','UNKNOWN')),
  transaction_at TIMESTAMPTZ,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'NEEDS_REVIEW',
  matched_notification_id UUID REFERENCES sp_payment_notifications(id) ON DELETE SET NULL,
  ledger_entry_id UUID REFERENCES sp_ledger(id) ON DELETE SET NULL,
  review_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS sp_payment_statement_rows_reference_uq
 ON sp_payment_statement_rows(merchant_id,account_id,upper(transaction_reference))
 WHERE transaction_reference IS NOT NULL AND transaction_reference <> '';
CREATE INDEX IF NOT EXISTS sp_payment_statement_rows_upload_idx
 ON sp_payment_statement_rows(upload_id,created_at);
CREATE INDEX IF NOT EXISTS sp_payment_statement_rows_review_idx
 ON sp_payment_statement_rows(merchant_id,status,created_at DESC);
