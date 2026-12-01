-- name: LockLoginAttempts :exec
-- Serialises attempts on one customer ID (existing or not) until the
-- transaction ends, so concurrent guesses are counted one by one.
SELECT pg_advisory_xact_lock(hashtextextended('login:' || @customer_id::text, 0));

-- name: LoginFailures :one
-- Failures (wrong password or authenticator code) since the last successful
-- login, for any attempted customer ID: unknown IDs follow the same rules as
-- real ones. locked_from is the latest failure that completed 5 within 15
-- minutes; the ID is locked for 15 minutes from then.
WITH last_success AS (
    SELECT COALESCE(max(e.created_at), '-infinity'::timestamptz) AS at
    FROM login_events AS e
    WHERE e.customer_id_attempted = @customer_id AND e.outcome = 'success'
), failures AS (
    SELECT e.created_at
    FROM login_events AS e, last_success
    WHERE e.customer_id_attempted = @customer_id
      AND e.outcome IN ('bad_password', 'bad_totp')
      AND e.created_at > last_success.at
      AND e.created_at > now() - interval '30 minutes'
)
SELECT
    (SELECT count(*) FROM failures WHERE failures.created_at > now() - interval '15 minutes')::int AS recent,
    (SELECT max(f1.created_at) FROM failures AS f1
     WHERE (SELECT count(*) FROM failures AS f2
            WHERE f2.created_at > f1.created_at - interval '15 minutes'
              AND f2.created_at <= f1.created_at) >= 5)::timestamptz AS locked_from;

-- name: InsertLoginEvent :one
INSERT INTO login_events (user_id, customer_id_attempted, ip, user_agent, outcome)
VALUES ($1, $2, $3, $4, $5)
RETURNING id;

-- name: SetLoginEventOutcome :exec
UPDATE login_events SET outcome = $2 WHERE id = $1;

-- name: DeleteLoginEvent :exec
DELETE FROM login_events WHERE id = $1;

-- name: PreviousLogin :one
SELECT created_at, ip FROM login_events
WHERE user_id = $1 AND outcome = 'success'
ORDER BY created_at DESC
LIMIT 1;

-- name: LoginHistory :many
-- Keyset pagination, newest first: rows strictly before the cursor.
SELECT id, created_at, ip, user_agent, outcome FROM login_events
WHERE user_id = @user_id AND (created_at, id) < (@before_at::timestamptz, @before_id::uuid)
ORDER BY created_at DESC, id DESC
LIMIT @max_rows;
