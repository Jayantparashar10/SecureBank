-- In-app notifications.

-- name: InsertNotification :exec
INSERT INTO notifications (user_id, kind, title, body) VALUES ($1, $2, $3, $4);

-- name: ListNotifications :many
-- Newest first, keyset on (created_at, id).
SELECT id, kind, title, body, read_at, created_at FROM notifications
WHERE user_id = @user_id AND (NOT @unread_only::bool OR read_at IS NULL)
  AND (created_at, id) < (@before_at::timestamptz, @before_id::uuid)
ORDER BY created_at DESC, id DESC
LIMIT @max_rows;

-- name: CountUnreadNotifications :one
SELECT count(*)::int FROM notifications WHERE user_id = $1 AND read_at IS NULL;

-- name: MarkNotificationRead :execrows
-- Ownership in the query: another user's notification is "not found". Reading twice keeps the first time.
UPDATE notifications SET read_at = COALESCE(read_at, now()) WHERE id = $1 AND user_id = $2;
