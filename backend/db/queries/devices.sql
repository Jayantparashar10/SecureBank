-- name: FindDevice :one
SELECT id FROM devices WHERE user_id = $1 AND cookie_hash = $2 AND revoked_at IS NULL;

-- name: TouchDevice :exec
UPDATE devices SET last_seen_at = now() WHERE id = $1;

-- name: InsertDevice :one
INSERT INTO devices (user_id, cookie_hash, label) VALUES ($1, $2, $3)
RETURNING id;

-- name: ListDevices :many
SELECT id, label, created_at, last_seen_at FROM devices
WHERE user_id = $1 AND revoked_at IS NULL
ORDER BY last_seen_at DESC;

-- name: RevokeDevice :execrows
UPDATE devices SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL;
