-- Limits count a transfer on the day it was decided (completed or held), not
-- the day its draft was created: a draft made at 23:55 IST and confirmed at
-- 00:01 counts towards the day its money moves.

-- +goose Up
ALTER TABLE transfers ADD COLUMN decided_at timestamptz;
UPDATE transfers SET decided_at = COALESCE(completed_at, created_at)
WHERE kind = 'transfer' AND status IN ('completed', 'held', 'rejected', 'failed');
CREATE INDEX transfers_initiated_decided ON transfers (initiated_by, decided_at);

-- +goose Down
DROP INDEX transfers_initiated_decided;
ALTER TABLE transfers DROP COLUMN decided_at;
