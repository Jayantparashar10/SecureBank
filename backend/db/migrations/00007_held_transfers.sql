-- B18: the manager's queue of held transfers.

-- +goose Up
CREATE INDEX transfers_held ON transfers (created_at, id) WHERE status = 'held';

-- +goose Down
DROP INDEX transfers_held;
