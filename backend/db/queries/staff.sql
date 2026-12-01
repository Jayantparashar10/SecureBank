-- Staff console. Queues are oldest first (keyset on created_at, id).

-- name: ListKYC :many
SELECT k.id, k.doc_type, k.status, k.created_at, u.customer_id, u.full_name
FROM kyc_documents AS k
JOIN users AS u ON u.id = k.user_id
WHERE k.status = @status AND (k.created_at, k.id) > (@after_at::timestamptz, @after_id::uuid)
ORDER BY k.created_at, k.id
LIMIT @max_rows;

-- name: GetKYCReview :one
SELECT k.id, k.doc_type, k.mime, k.size_bytes, k.sha256, k.status, k.reject_reason, k.created_at,
       u.id AS user_id, u.customer_id, u.full_name, u.email, u.mobile, u.created_at AS joined_at
FROM kyc_documents AS k
JOIN users AS u ON u.id = k.user_id
WHERE k.id = $1;

-- name: DecideKYC :one
-- Only a pending document can be decided, once: a concurrent second decision matches nothing.
UPDATE kyc_documents SET status = @status, reviewed_by = @reviewer, reject_reason = @reject_reason
WHERE id = @id AND status = 'pending'
RETURNING user_id;

-- name: SetUserStatusFrom :execrows
UPDATE users SET status = @to_status WHERE id = @id AND status = @from_status;

-- name: GetCustomerByCustomerID :one
SELECT * FROM users WHERE customer_id = $1 AND role = 'customer';

-- name: ListUserAccounts :many
SELECT * FROM accounts WHERE user_id = $1 ORDER BY created_at;

-- name: GetUserAccount :one
-- Ownership in the query: another customer's account is "not found".
SELECT * FROM accounts WHERE id = $1 AND user_id = $2;

-- name: InsertStaffRequest :one
INSERT INTO staff_requests (type, target_user_id, target_account_id, payload, reason, maker_id, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id;

-- name: GetStaffRequest :one
SELECT * FROM staff_requests WHERE id = $1;

-- name: DecideStaffRequest :one
-- Only a pending, unexpired request is decided, once. The CHECK on the table
-- refuses checker_id = maker_id even if the service check were missing.
UPDATE staff_requests SET status = @status, checker_id = @checker_id, decided_at = now()
WHERE id = @id AND status = 'pending' AND expires_at > now()
RETURNING *;

-- name: ExpireStaffRequest :exec
UPDATE staff_requests SET status = 'expired' WHERE id = $1 AND status = 'pending' AND expires_at <= now();

-- name: ListStaffRequests :many
-- "expired" also covers pending requests past their expiry that the cron job hasn't marked yet.
SELECT r.id, r.type, r.status, r.reason, r.payload, r.created_at, r.expires_at,
       u.customer_id AS target_customer_id, m.customer_id AS maker_customer_id, a.account_number
FROM staff_requests AS r
JOIN users AS u ON u.id = r.target_user_id
JOIN users AS m ON m.id = r.maker_id
LEFT JOIN accounts AS a ON a.id = r.target_account_id
WHERE ((@status::text = 'expired' AND (r.status = 'expired' OR (r.status = 'pending' AND r.expires_at <= now())))
    OR (@status::text <> 'expired' AND r.status = @status::text AND (r.status <> 'pending' OR r.expires_at > now())))
  AND (r.created_at, r.id) > (@after_at::timestamptz, @after_id::uuid)
ORDER BY r.created_at, r.id
LIMIT @max_rows;

-- name: SetAccountStatusFrom :execrows
UPDATE accounts SET status = @to_status WHERE id = @id AND user_id = @user_id AND status = @from_status;

-- name: DeleteTOTP :exec
DELETE FROM totp_credentials WHERE user_id = $1;

-- name: StaffSummary :one
-- What waits for staff (the console's overview): the same conditions as the
-- KYC queue, the live pending requests and the held-transfer queue.
SELECT
  (SELECT count(*) FROM kyc_documents WHERE status = 'pending') AS pending_kyc,
  (SELECT count(*) FROM staff_requests WHERE status = 'pending' AND expires_at > now()) AS pending_requests,
  (SELECT count(*) FROM transfers WHERE kind = 'transfer' AND status = 'held') AS held_transfers;
