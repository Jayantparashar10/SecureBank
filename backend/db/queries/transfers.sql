-- Customer transfers (kind = 'transfer').

-- name: InsertTransfer :one
-- ON CONFLICT DO NOTHING: a repeated Idempotency-Key (or, rarely, a reference
-- clash) returns no row instead of aborting the transaction.
INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by, amount_paise, remark,
                       status, idempotency_key, expires_at)
VALUES ($1, 'transfer', $2, $3, $4, $5, $6, $7, 'awaiting_pin', $8, $9)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: GetTransferByKey :one
SELECT * FROM transfers WHERE initiated_by = $1 AND idempotency_key = $2;

-- name: GetOwnTransfer :one
-- Ownership in the query: another customer's transfer is "not found".
SELECT * FROM transfers WHERE id = $1 AND initiated_by = $2 AND kind = 'transfer';

-- name: LockOwnTransfer :one
SELECT * FROM transfers WHERE id = $1 AND initiated_by = $2 AND kind = 'transfer' AND status = @status FOR UPDATE;

-- name: AdvanceTransfer :execrows
UPDATE transfers SET status = @to_status, expires_at = @expires_at WHERE id = @id AND status = @from_status;

-- name: FinishTransfer :exec
-- Only inside the confirmation's (or release's) transaction, with the transfer
-- row locked. A NULL hold_reason keeps the existing one, so a released transfer
-- still says why it was held; decided_at keeps the first decision (a held
-- transfer has counted towards the limits since it was held).
UPDATE transfers SET status = @status, hold_reason = COALESCE(sqlc.narg(hold_reason)::text, hold_reason), completed_at = @completed_at,
    decided_at = COALESCE(decided_at, @decided_at::timestamptz)
WHERE id = @id;

-- name: CancelTransfer :execrows
UPDATE transfers SET status = 'cancelled'
WHERE id = $1 AND initiated_by = $2 AND status IN ('awaiting_pin', 'awaiting_otp');

-- name: ExpireTransfer :execrows
UPDATE transfers SET status = 'expired'
WHERE id = $1 AND status IN ('awaiting_pin', 'awaiting_otp') AND expires_at <= @now::timestamptz;

-- name: TransferUsage :one
-- What counts towards the limits: completed and held transfers (money moved
-- or waiting for review), by when they were decided; not drafts, failures or
-- cancellations.
SELECT COALESCE(sum(amount_paise) FILTER (WHERE decided_at >= @day_start::timestamptz), 0)::bigint AS day_total,
       count(*) FILTER (WHERE decided_at > @hour_ago::timestamptz)::int AS hour_count,
       min(decided_at) FILTER (WHERE decided_at > @hour_ago::timestamptz)::timestamptz AS oldest_in_hour
FROM transfers
WHERE initiated_by = @user_id AND kind = 'transfer' AND status IN ('completed', 'held') AND id <> @exclude_id
  AND decided_at >= LEAST(@day_start::timestamptz, @hour_ago::timestamptz);

-- name: TransferHistory :many
-- The status history is the transfer's audit trail (every change is audited as transfer_<status>).
SELECT action, created_at FROM audit_log WHERE target_type = 'transfers' AND target_id = $1 ORDER BY seq;

-- name: GetAccount :one
SELECT * FROM accounts WHERE id = $1;

-- name: PayeeAccountName :one
SELECT u.full_name FROM accounts AS a JOIN users AS u ON u.id = a.user_id WHERE a.id = $1;

-- Fraud holds.

-- name: PayeeActiveAt :one
SELECT active_at FROM payees WHERE id = $1;

-- name: NewDeviceSince :one
-- A device row is created by the first full sign-in from that device.
SELECT EXISTS (SELECT 1 FROM devices WHERE user_id = $1 AND created_at > @since::timestamptz);

-- name: ListHeldTransfers :many
-- The manager's queue, oldest first.
SELECT t.id, t.reference, t.amount_paise, t.hold_reason, t.created_at, u.customer_id
FROM transfers AS t
JOIN users AS u ON u.id = t.initiated_by
WHERE t.kind = 'transfer' AND t.status = 'held' AND (t.created_at, t.id) > (@after_at::timestamptz, @after_id::uuid)
ORDER BY t.created_at, t.id
LIMIT @max_rows;

-- name: GetCustomerTransfer :one
SELECT * FROM transfers WHERE id = $1 AND kind = 'transfer';

-- name: LockHeldTransfer :one
SELECT * FROM transfers WHERE id = $1 AND kind = 'transfer' AND status = 'held' FOR UPDATE;

-- name: RejectHeldTransfer :one
-- Only a held transfer, once: a concurrent release or rejection matches nothing.
UPDATE transfers SET status = 'rejected' WHERE id = $1 AND kind = 'transfer' AND status = 'held'
RETURNING *;
