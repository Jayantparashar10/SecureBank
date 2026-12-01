-- name: InsertPIN :execrows
-- Onboarding sets the PIN once; changing it is /me/pin.
INSERT INTO transaction_pins (user_id, pin_hash) VALUES ($1, $2)
ON CONFLICT (user_id) DO NOTHING;

-- name: ReservePINAttempt :one
-- Counts the attempt before the hash is checked, so concurrent guesses can
-- never get more than 3 checks. No row: no PIN, or locked.
UPDATE transaction_pins SET failed_count = failed_count + 1
WHERE user_id = $1 AND failed_count < 3
RETURNING pin_hash, failed_count;

-- name: ClearPINAttempts :exec
UPDATE transaction_pins SET failed_count = 0 WHERE user_id = $1;

-- name: PINExists :one
SELECT EXISTS (SELECT 1 FROM transaction_pins WHERE user_id = $1);

-- name: ReplacePIN :execrows
-- Change or reset: also clears a lock.
UPDATE transaction_pins SET pin_hash = $2, failed_count = 0 WHERE user_id = $1;

-- name: PINFailedCount :one
SELECT failed_count FROM transaction_pins WHERE user_id = $1;
