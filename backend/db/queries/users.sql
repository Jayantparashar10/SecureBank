-- name: CreateUser :one
INSERT INTO users (customer_id, role, full_name, email, mobile, password_hash)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1;

-- name: GetUserByEmail :one
-- email is citext, so the match ignores case.
SELECT * FROM users WHERE email = $1;

-- name: MarkEmailVerified :exec
UPDATE users SET email_verified_at = now() WHERE id = $1 AND email_verified_at IS NULL;

-- name: GetUserByCustomerID :one
SELECT * FROM users WHERE customer_id = $1;

-- name: UpdatePassword :exec
UPDATE users SET password_hash = $2 WHERE id = $1;

-- name: UpdateEmail :exec
UPDATE users SET email = $2, email_verified_at = now() WHERE id = $1;

-- name: FreezeUser :exec
UPDATE users SET status = 'frozen' WHERE id = $1 AND status = 'active';

-- name: FreezeUserAccounts :exec
UPDATE accounts SET status = 'frozen' WHERE user_id = $1 AND status = 'active';
