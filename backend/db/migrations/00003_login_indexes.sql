-- Indexes for the login lockout (B11): failures per attempted customer ID,
-- the previous successful login per user, and a user's devices.

-- +goose Up
CREATE INDEX login_events_attempted_at ON login_events (customer_id_attempted, created_at);
CREATE INDEX login_events_user_at ON login_events (user_id, created_at) WHERE user_id IS NOT NULL;
CREATE INDEX devices_user ON devices (user_id);

-- +goose Down
DROP INDEX devices_user;
DROP INDEX login_events_user_at;
DROP INDEX login_events_attempted_at;
