-- Payees. Times come from Go (the service clock), so tests can move them.

-- name: FindPayeeAccountByNumber :one
-- Only another customer's active savings account can become a payee.
SELECT a.id, a.user_id, a.account_number, u.full_name
FROM accounts AS a
JOIN users AS u ON u.id = a.user_id
WHERE a.account_number = $1 AND a.type = 'savings' AND a.status = 'active';

-- name: FindPayeeAccountByHandle :one
SELECT a.id, a.user_id, a.account_number, u.full_name
FROM accounts AS a
JOIN users AS u ON u.id = a.user_id
WHERE a.handle = $1 AND a.type = 'savings' AND a.status = 'active';

-- name: GetPayeeAccount :one
SELECT a.id, a.user_id, a.account_number, u.full_name
FROM accounts AS a
JOIN users AS u ON u.id = a.user_id
WHERE a.id = $1 AND a.type = 'savings' AND a.status = 'active';

-- name: InsertPayeeLookup :exec
INSERT INTO payee_lookups (user_id, account_id, token_hash, expires_at) VALUES ($1, $2, $3, $4);

-- name: TakePayeeLookup :one
-- Single use: the token is deleted as it is redeemed, by its owner only.
DELETE FROM payee_lookups WHERE token_hash = $1 AND user_id = $2 AND expires_at > @now::timestamptz
RETURNING account_id;

-- name: CurrentPayeeFor :one
SELECT * FROM payees WHERE owner_user_id = $1 AND payee_account_id = $2 AND status <> 'removed';

-- name: InsertPayee :one
INSERT INTO payees (owner_user_id, payee_account_id, nickname) VALUES ($1, $2, $3) RETURNING id;

-- name: RenamePendingPayee :exec
UPDATE payees SET nickname = $3 WHERE id = $1 AND owner_user_id = $2 AND status = 'pending_otp';

-- name: GetPayee :one
-- Ownership in the query: another customer's payee is "not found".
SELECT * FROM payees WHERE id = $1 AND owner_user_id = $2 AND status <> 'removed';

-- name: StartPayeeCooling :execrows
UPDATE payees SET status = 'cooling', active_at = $3
WHERE id = $1 AND owner_user_id = $2 AND status = 'pending_otp';

-- name: ListPayees :many
SELECT p.id, p.nickname, p.status, p.active_at, a.account_number, u.full_name
FROM payees AS p
JOIN accounts AS a ON a.id = p.payee_account_id
JOIN users AS u ON u.id = a.user_id
WHERE p.owner_user_id = $1 AND p.status <> 'removed'
ORDER BY p.created_at, p.id;

-- name: RemovePayee :execrows
UPDATE payees SET status = 'removed' WHERE id = $1 AND owner_user_id = $2 AND status <> 'removed';
