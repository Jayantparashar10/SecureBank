-- B14. The Bank Treasury: the source of welcome credits and cash deposits.
-- Exactly one exists (accounts_one_treasury_idx); its balance may go negative.
-- 100000000008 is a 12-digit number with a valid Luhn check digit.
-- One savings account per customer, so a repeated KYC approval can never pay
-- the welcome credit twice.

-- +goose Up
INSERT INTO accounts (account_number, type, balance_paise)
VALUES ('100000000008', 'treasury', 0)
ON CONFLICT DO NOTHING;

CREATE UNIQUE INDEX accounts_one_savings_per_user_idx ON accounts (user_id) WHERE type = 'savings';

-- +goose Down
DROP INDEX accounts_one_savings_per_user_idx;

DELETE FROM accounts WHERE type = 'treasury' AND account_number = '100000000008'
    AND NOT EXISTS (SELECT 1 FROM ledger_entries WHERE account_id = accounts.id);
