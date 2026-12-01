-- name: InsertEmailLog :exec
-- Delivery record only: never the message body or any code in it.
INSERT INTO email_log (user_id, template, status, error)
VALUES (@user_id, @template, @status, @error);
