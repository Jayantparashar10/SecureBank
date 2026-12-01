-- Least privilege for the runtime role. sb_app gets plain read/write on the
-- application tables, but only SELECT and INSERT on audit_log and
-- ledger_entries, so history cannot be rewritten. No DDL, and no access to
-- goose_db_version. The role itself is created outside migrations (Neon SQL
-- editor in the cloud, backend/db/init/ locally).

-- +goose Up
GRANT USAGE ON SCHEMA public TO sb_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    users, totp_credentials, recovery_codes, transaction_pins, sessions,
    user_sessions, devices, login_events, otp_challenges, email_log,
    kyc_documents, accounts, payees, payee_lookups, transfers,
    staff_requests, notifications, rate_limits
TO sb_app;

GRANT SELECT, INSERT ON audit_log, ledger_entries TO sb_app;
GRANT USAGE ON SEQUENCE audit_log_seq_seq, ledger_entries_id_seq TO sb_app;

-- +goose Down
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sb_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sb_app;
REVOKE USAGE ON SCHEMA public FROM sb_app;
