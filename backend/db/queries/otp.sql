-- name: LockUserForOTP :one
-- Serializes Issue per user, so concurrent requests can't both pass the limits.
SELECT id FROM users WHERE id = $1 FOR UPDATE;

-- name: OTPIssueLimits :one
-- How many codes the user got in the last rolling hour, when the oldest of
-- those leaves the window, and how long until another code for this purpose
-- may be sent (60 s spacing). Waits are seconds; <= 0 means no wait.
SELECT
    count(*) FILTER (WHERE created_at > now() - interval '1 hour')::int AS last_hour,
    COALESCE(EXTRACT(EPOCH FROM
        min(created_at) FILTER (WHERE created_at > now() - interval '1 hour')
        + interval '1 hour' - now()), 0)::float8 AS hour_wait_seconds,
    COALESCE(EXTRACT(EPOCH FROM
        max(created_at) FILTER (WHERE purpose = @purpose)
        + interval '60 seconds' - now()), 0)::float8 AS resend_wait_seconds
FROM otp_challenges
WHERE user_id = @user_id;

-- name: CloseOpenOTPs :exec
-- A new code replaces any still-open code for the same purpose.
UPDATE otp_challenges SET expires_at = now()
WHERE user_id = @user_id AND purpose = @purpose
  AND consumed_at IS NULL AND expires_at > now();

-- name: InsertOTP :one
INSERT INTO otp_challenges (id, user_id, purpose, context_hash, code_hash, expires_at)
VALUES (@id, @user_id, @purpose, @context_hash, @code_hash, now() + interval '5 minutes')
RETURNING expires_at;

-- name: CountOTPAttempt :one
-- Counts a guess before it is checked; no row back means the challenge is
-- unknown, used or out of attempts.
UPDATE otp_challenges SET attempts = attempts + 1
WHERE id = @id AND user_id = @user_id AND purpose = @purpose
  AND consumed_at IS NULL AND attempts < 3
RETURNING code_hash, attempts;

-- name: OTPOutOfAttempts :one
SELECT attempts >= 3 AS locked
FROM otp_challenges
WHERE id = @id AND user_id = @user_id AND purpose = @purpose AND consumed_at IS NULL;

-- name: ConsumeOTP :one
-- Single use, in one atomic statement: of two concurrent
-- verifies of the same code, exactly one gets a row back.
UPDATE otp_challenges SET consumed_at = now()
WHERE id = @id AND user_id = @user_id AND purpose = @purpose AND context_hash = @context_hash
  AND consumed_at IS NULL AND expires_at > now() AND attempts <= 3
RETURNING id;
