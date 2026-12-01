-- cmd/seed only: demo users and history. Money still moves only through
-- accounts.Post; these just create the rows the services would have created.

-- name: SeedUser :one
INSERT INTO users (customer_id, role, full_name, email, mobile, password_hash, status, email_verified_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, now())
ON CONFLICT (customer_id) DO NOTHING
RETURNING *;

-- name: PendingKYCID :one
SELECT id FROM kyc_documents WHERE user_id = $1 AND status = 'pending';

-- name: SeedPayee :one
-- Active from the start: the seeded history is older than any cooling period.
INSERT INTO payees (owner_user_id, payee_account_id, nickname, status, active_at, created_at)
VALUES (@owner_user_id, @payee_account_id, @nickname, 'active', @at::timestamptz, @at::timestamptz)
RETURNING id;

-- name: SeedTransfer :one
-- Inserted as completed and posted by accounts.Post in the same transaction.
INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by, amount_paise, remark,
                       status, idempotency_key, completed_at, decided_at, created_at)
VALUES (@reference, 'transfer', @from_account_id, @to_account_id, @payee_id, @initiated_by, @amount_paise, @remark,
        'completed', @idempotency_key, @at::timestamptz, @at::timestamptz, @at::timestamptz)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: SeedBackdateOpening :exec
-- The account and its welcome credit are dated before the seeded history
-- (only the dates: the ledger rows and audit entries keep the real time).
WITH acct AS (UPDATE accounts AS a SET created_at = @at::timestamptz WHERE a.id = @account_id RETURNING a.id)
UPDATE transfers AS t SET created_at = @at::timestamptz, completed_at = @at::timestamptz, decided_at = @at::timestamptz
WHERE t.to_account_id = (SELECT acct.id FROM acct) AND t.kind = 'welcome_credit';
