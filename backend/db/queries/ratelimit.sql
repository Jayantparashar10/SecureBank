-- name: HitRateLimit :one
-- Counts one hit in the current window. Atomic across serverless instances:
-- concurrent hits on the same key serialize on the row.
INSERT INTO rate_limits (key, window_start, count)
VALUES (@key, @window_start, 1)
ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
RETURNING count;
