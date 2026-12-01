-- name: LockAuditChain :exec
-- One chain: entries are appended one at a time, in order, until the
-- transaction ends. The constant only has to be unique among advisory locks.
SELECT pg_advisory_xact_lock(7101);

-- name: LastAuditHash :one
SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1;

-- name: InsertAudit :exec
INSERT INTO audit_log (actor_user_id, actor_role, category, action, target_type, target_id,
                       ip, request_id, details, prev_hash, hash, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

-- Verification and the audit views.

-- name: AuditChainPage :many
-- The chain in order, for verification.
SELECT seq, actor_user_id, COALESCE(actor_role, '')::text AS actor_role, category, action, COALESCE(target_type, '')::text AS target_type,
       COALESCE(target_id, '')::text AS target_id, ip, request_id, details, prev_hash, hash, created_at
FROM audit_log WHERE seq > @after_seq ORDER BY seq LIMIT @max_rows;

-- name: ListAuditLog :many
-- Newest first, keyset on seq. security_only: the security events view (the
-- security category, plus fraud holds).
SELECT a.seq, a.created_at, a.actor_role, u.customer_id AS actor_customer_id, a.category, a.action, a.target_type, a.target_id, a.ip, a.details
FROM audit_log AS a
LEFT JOIN users AS u ON u.id = a.actor_user_id
WHERE a.seq < @before_seq AND a.created_at >= @from_at::timestamptz AND a.created_at < @to_at::timestamptz
  AND (@action::text = '' OR a.action = @action::text)
  AND (@reason::text = '' OR a.details->>'reason' = @reason::text)
  AND (NOT @security_only::bool OR a.category = 'security' OR a.action = 'transfer_held')
ORDER BY a.seq DESC
LIMIT @max_rows;
