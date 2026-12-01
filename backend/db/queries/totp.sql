-- name: UpsertPendingTOTP :execrows
-- Starts (or restarts) enrolment. A confirmed secret is never replaced here:
-- only the staff authenticator reset deletes it.
INSERT INTO totp_credentials (user_id, secret_enc)
VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE
    SET secret_enc = EXCLUDED.secret_enc, last_used_step = 0, created_at = now()
    WHERE totp_credentials.confirmed_at IS NULL;

-- name: GetTOTP :one
SELECT * FROM totp_credentials WHERE user_id = $1;

-- name: ConfirmTOTP :execrows
-- Atomic: only one concurrent confirm can win, and only with a fresh step.
UPDATE totp_credentials
SET confirmed_at = now(), last_used_step = @step
WHERE user_id = @user_id AND confirmed_at IS NULL AND last_used_step < @step;

-- name: UseTOTPStep :execrows
-- Replay guard: a step at or below the last accepted one never passes.
UPDATE totp_credentials
SET last_used_step = @step
WHERE user_id = @user_id AND confirmed_at IS NOT NULL AND last_used_step < @step;

-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE user_id = $1;

-- name: InsertRecoveryCode :exec
INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2);

-- name: UseRecoveryCode :execrows
-- Atomic single use.
UPDATE recovery_codes SET used_at = now()
WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL;
