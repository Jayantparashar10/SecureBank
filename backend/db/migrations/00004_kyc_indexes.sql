-- A user's latest KYC document (onboarding status, B13).

-- +goose Up
CREATE INDEX kyc_documents_user_at ON kyc_documents (user_id, created_at);

-- +goose Down
DROP INDEX kyc_documents_user_at;
