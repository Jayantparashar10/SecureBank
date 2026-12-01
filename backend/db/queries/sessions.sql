-- name: InsertUserSession :exec
INSERT INTO user_sessions (user_id, token, device_id, ip, user_agent)
VALUES ($1, $2, $3, $4, $5);

-- name: RevokeOtherSessions :exec
-- One active session per user: drop every other session of this user, both
-- the mapping and the scs session row, in one statement.
WITH revoked AS (
    DELETE FROM user_sessions AS us
    WHERE us.user_id = @user_id AND us.token <> @keep_token
    RETURNING us.token
)
DELETE FROM sessions AS s
WHERE s.token IN (SELECT revoked.token FROM revoked);

-- name: DeleteUserSession :exec
DELETE FROM user_sessions WHERE token = $1;

-- name: RevokeAllSessions :exec
-- Ends every tracked session of the user (password reset, self-freeze).
WITH revoked AS (
    DELETE FROM user_sessions AS us WHERE us.user_id = @user_id RETURNING us.token
)
DELETE FROM sessions AS s WHERE s.token IN (SELECT revoked.token FROM revoked);

-- name: ListUserSessions :many
SELECT us.id, us.token, us.ip, us.user_agent, us.created_at, us.last_seen_at, d.label AS device_label
FROM user_sessions AS us
LEFT JOIN devices AS d ON d.id = us.device_id
WHERE us.user_id = $1
ORDER BY us.created_at DESC;

-- name: RevokeUserSession :one
-- Ownership is in the query: another user's session ID matches nothing (404).
WITH revoked AS (
    DELETE FROM user_sessions AS us WHERE us.id = @id AND us.user_id = @user_id RETURNING us.token
), gone AS (
    DELETE FROM sessions AS s WHERE s.token IN (SELECT revoked.token FROM revoked)
)
SELECT revoked.token FROM revoked;

-- name: TouchUserSession :execrows
-- Every request of a full session: no row means it was revoked or logged out.
UPDATE user_sessions SET last_seen_at = now() WHERE token = $1;
