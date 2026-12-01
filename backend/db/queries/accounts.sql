-- name: CreateAccount :one
INSERT INTO accounts (user_id, account_number, handle, type, balance_paise)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: OpenAccount :one
-- ON CONFLICT DO NOTHING: a clash on the number or handle returns no row
-- instead of aborting the caller's transaction, and the caller draws again.
INSERT INTO accounts (user_id, account_number, handle, type)
VALUES ($1, $2, $3, 'savings')
ON CONFLICT DO NOTHING
RETURNING *;

-- name: TreasuryAccount :one
SELECT * FROM accounts WHERE type = 'treasury';

-- name: LockAccount :one
-- FOR NO KEY UPDATE, not FOR UPDATE: it still serialises every balance change
-- on the row, but doesn't conflict with the KEY SHARE locks that foreign-key
-- checks take (inserting a transfer or ledger row that references the
-- account). With FOR UPDATE, two posts that each inserted their transfer row
-- deadlock on each other's KEY SHARE, whatever the lock order.
SELECT * FROM accounts WHERE id = $1 FOR NO KEY UPDATE;

-- name: SetBalance :exec
UPDATE accounts SET balance_paise = $2 WHERE id = $1;

-- name: InsertLedgerEntry :exec
INSERT INTO ledger_entries (transfer_id, account_id, amount_paise, balance_after_paise)
VALUES ($1, $2, $3, $4);

-- name: InsertCompletedTransfer :one
-- Internal credits (welcome credit, cash deposit) are created already
-- completed, in the transaction that posts them.
INSERT INTO transfers (reference, kind, from_account_id, to_account_id, initiated_by, amount_paise, remark, status, completed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'completed', now())
ON CONFLICT DO NOTHING
RETURNING *;

-- name: HasSavingsAccount :one
SELECT EXISTS (SELECT 1 FROM accounts WHERE user_id = $1 AND type = 'savings');

-- name: AccountsOutOfBalance :many
-- Reconciliation: the cached balance must equal the sum of the account's ledger rows.
SELECT a.id, a.balance_paise, COALESCE(sum(l.amount_paise), 0)::bigint AS ledger_sum
FROM accounts AS a
LEFT JOIN ledger_entries AS l ON l.account_id = a.id
GROUP BY a.id
HAVING a.balance_paise <> COALESCE(sum(l.amount_paise), 0);

-- name: TransfersOutOfBalance :many
-- Reconciliation: a completed transfer has exactly one debit and one credit
-- summing to zero; any other status has no ledger rows at all.
SELECT t.id, t.status, count(l.id)::int AS entries, COALESCE(sum(l.amount_paise), 0)::bigint AS total
FROM transfers AS t
LEFT JOIN ledger_entries AS l ON l.transfer_id = t.id
GROUP BY t.id
HAVING (t.status = 'completed' AND (count(l.id) <> 2 OR COALESCE(sum(l.amount_paise), 0) <> 0))
    OR (t.status <> 'completed' AND count(l.id) <> 0);
