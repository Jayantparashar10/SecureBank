-- name: MarkKYCSubmitted :execrows
-- Only an onboarding user may submit, once: a concurrent second upload
-- waits on this row lock and then matches nothing.
UPDATE users SET status = 'pending_kyc' WHERE id = $1 AND status = 'onboarding';

-- name: InsertKYCDocument :exec
-- The ID is chosen by the caller: it is the ciphertext's associated data.
INSERT INTO kyc_documents (id, user_id, doc_type, mime, size_bytes, sha256, content_enc)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: GetKYCDocument :one
SELECT * FROM kyc_documents WHERE id = $1;

-- name: LatestKYC :one
SELECT status, reject_reason FROM kyc_documents
WHERE user_id = $1
ORDER BY created_at DESC
LIMIT 1;
