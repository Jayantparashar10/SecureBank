-- The daily cleanup. Every statement is conditional on the row being
-- stale, so a second run (Vercel may deliver one twice) changes nothing.

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expiry <= now();

-- name: DeleteOrphanUserSessions :execrows
-- A mapping is written just before its scs session row, so only one older
-- than any session can live (30 min absolute) is an orphan for certain.
DELETE FROM user_sessions AS us
WHERE us.created_at <= now() - interval '1 hour'
  AND NOT EXISTS (SELECT 1 FROM sessions AS s WHERE s.token = us.token);

-- name: DeleteOldOTPChallenges :execrows
-- Codes from the last hour stay: they count towards the 5-per-rolling-hour limit.
DELETE FROM otp_challenges WHERE expires_at <= now() AND created_at <= now() - interval '1 hour';

-- name: DeleteExpiredPayeeLookups :execrows
DELETE FROM payee_lookups WHERE expires_at <= now();

-- name: DeleteOldRateLimits :execrows
-- @before is now minus the longest policy window, so every deleted window has ended.
DELETE FROM rate_limits WHERE window_start <= @before::timestamptz;

-- name: ExpireStaleStaffRequests :execrows
UPDATE staff_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= now();

-- name: ListStaleTransfers :many
SELECT * FROM transfers
WHERE status IN ('awaiting_pin', 'awaiting_otp') AND expires_at <= @now::timestamptz
ORDER BY created_at, id;
