-- Accounts and statements.

-- name: ListAccountTransactions :many
-- Newest first, keyset on (created_at, id). The payer sees their transfers that
-- reached a decision (completed, held, failed, rejected); the receiver sees only
-- money that arrived. balance_after exists only for completed ones (ledger rows).
SELECT t.id, t.reference, t.kind, (t.from_account_id = @account_id::uuid)::bool AS outgoing, t.amount_paise, t.remark,
       t.status, t.created_at, l.balance_after_paise AS balance_after, cu.full_name AS counterparty_name
FROM transfers AS t
LEFT JOIN ledger_entries AS l ON l.transfer_id = t.id AND l.account_id = @account_id::uuid
JOIN accounts AS ca ON ca.id = CASE WHEN t.from_account_id = @account_id::uuid THEN t.to_account_id ELSE t.from_account_id END
LEFT JOIN users AS cu ON cu.id = ca.user_id
WHERE ((t.from_account_id = @account_id::uuid AND t.status IN ('completed', 'held', 'failed', 'rejected'))
    OR (t.to_account_id = @account_id::uuid AND t.status = 'completed'))
  AND t.created_at >= @from_at::timestamptz AND t.created_at < @to_at::timestamptz
  AND (t.created_at, t.id) < (@before_at::timestamptz, @before_id::uuid)
ORDER BY t.created_at DESC, t.id DESC
LIMIT @max_rows;
