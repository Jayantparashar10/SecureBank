-- B19: an account's transactions (both sides of a transfer) and a user's
-- notifications, newest first.

-- +goose Up
CREATE INDEX transfers_from_at ON transfers (from_account_id, created_at, id);
CREATE INDEX transfers_to_at ON transfers (to_account_id, created_at, id);
CREATE INDEX notifications_user_at ON notifications (user_id, created_at, id);

-- +goose Down
DROP INDEX notifications_user_at;
DROP INDEX transfers_to_at;
DROP INDEX transfers_from_at;
