-- Paykassma-only push-notification debit workflow.
-- Adds audit linkage without deleting or rewriting existing ledger/notification rows.
ALTER TABLE sp_payment_notifications
  ADD COLUMN IF NOT EXISTS amount_inr NUMERIC(20,2),
  ADD COLUMN IF NOT EXISTS transaction_reference TEXT,
  ADD COLUMN IF NOT EXISTS ledger_entry_id UUID,
  ADD COLUMN IF NOT EXISTS processing_note TEXT;

ALTER TABLE sp_payment_notifications
  DROP CONSTRAINT IF EXISTS sp_payment_notifications_status_check;

ALTER TABLE sp_payment_notifications
  ADD CONSTRAINT sp_payment_notifications_status_check
  CHECK (status IN (
    'PENDING','MATCHED','VERIFIED','REJECTED','DUPLICATE',
    'AUTO_DEBITED','INSUFFICIENT_BALANCE','NEEDS_REVIEW'
  ));

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname='sp_payment_notifications_ledger_entry_id_fkey'
      AND conrelid='sp_payment_notifications'::regclass
  ) THEN
    ALTER TABLE sp_payment_notifications
      ADD CONSTRAINT sp_payment_notifications_ledger_entry_id_fkey
      FOREIGN KEY (ledger_entry_id) REFERENCES sp_ledger(id);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS sp_payment_notifications_ledger_entry_idx
  ON sp_payment_notifications(ledger_entry_id);
