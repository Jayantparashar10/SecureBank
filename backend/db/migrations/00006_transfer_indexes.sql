-- B17: a customer's recent transfers, for the daily and hourly limits.

-- +goose Up
CREATE INDEX transfers_initiated_at ON transfers (initiated_by, created_at);

-- +goose Down
DROP INDEX transfers_initiated_at;
