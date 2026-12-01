-- SecureBank schema. Constraints here are the last line of defence: even a bug
-- in Go cannot store a negative balance, an unknown status or a request
-- approved by its own maker. Indexes for specific queries are added alongside
-- the queries that need them.

-- +goose Up
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE users (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id        text NOT NULL UNIQUE CHECK (customer_id ~ '^SB[0-9]{8}$'),
    role               text NOT NULL CHECK (role IN ('customer', 'support', 'manager', 'auditor')),
    full_name          text NOT NULL CHECK (full_name ~ '^[A-Za-z][A-Za-z .''-]{1,59}$'),
    email              citext NOT NULL UNIQUE CHECK (char_length(email) <= 254),
    email_verified_at  timestamptz,
    mobile             text NOT NULL CHECK (mobile ~ '^[6-9][0-9]{9}$'),
    password_hash      text NOT NULL,
    status             text NOT NULL DEFAULT 'onboarding'
                       CHECK (status IN ('onboarding', 'pending_kyc', 'active', 'frozen', 'closed')),
    failed_login_count integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    locked_until       timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE totp_credentials (
    user_id        uuid PRIMARY KEY REFERENCES users (id),
    secret_enc     bytea NOT NULL,               -- AES-256-GCM, associated data = user ID
    confirmed_at   timestamptz,
    last_used_step bigint NOT NULL DEFAULT 0,    -- replay guard
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id),
    code_hash  bytea NOT NULL,                   -- HMAC-SHA256
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, code_hash)
);

CREATE TABLE transaction_pins (
    user_id      uuid PRIMARY KEY REFERENCES users (id),
    pin_hash     text NOT NULL,                  -- Argon2id over HMAC(PIN_PEPPER, pin)
    failed_count integer NOT NULL DEFAULT 0 CHECK (failed_count BETWEEN 0 AND 3),
    locked_until timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Schema required by alexedwards/scs pgxstore (plus created_at).
CREATE TABLE sessions (
    token      text PRIMARY KEY,
    data       bytea NOT NULL,
    expiry     timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_expiry_idx ON sessions (expiry);

CREATE TABLE devices (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users (id),
    cookie_hash  bytea NOT NULL UNIQUE,
    label        text NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- No foreign key to sessions: scs writes the session row after the handler
-- returns, so the mapping is inserted before its session exists.
CREATE TABLE user_sessions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users (id),
    token        text NOT NULL UNIQUE,
    device_id    uuid REFERENCES devices (id),
    ip           inet NOT NULL,
    user_agent   text NOT NULL DEFAULT '',
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE login_events (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               uuid REFERENCES users (id),   -- NULL when the customer ID is unknown
    customer_id_attempted text NOT NULL CHECK (char_length(customer_id_attempted) <= 64),
    ip                    inet NOT NULL,
    user_agent            text NOT NULL DEFAULT '',
    outcome               text NOT NULL
                          CHECK (outcome IN ('success', 'bad_password', 'bad_totp', 'locked', 'captcha_failed')),
    created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE otp_challenges (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users (id),
    purpose      text NOT NULL CHECK (purpose IN (
                     'verify_email', 'login_reenroll', 'reset_password', 'change_password',
                     'change_pin', 'pin_reset', 'change_email_old', 'change_email_new',
                     'add_payee', 'transfer')),
    context_hash bytea NOT NULL,
    code_hash    bytea NOT NULL,                 -- HMAC(OTP_HMAC_KEY, challenge ID + code)
    attempts     integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    expires_at   timestamptz NOT NULL,
    consumed_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE email_log (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid REFERENCES users (id),
    template   text NOT NULL,
    status     text NOT NULL CHECK (status IN ('sent', 'failed')),
    error      text,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE kyc_documents (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL REFERENCES users (id),
    doc_type      text NOT NULL CHECK (doc_type IN ('national_id', 'passport', 'driving_licence')),
    mime          text NOT NULL CHECK (mime IN ('application/pdf', 'image/jpeg', 'image/png')),
    size_bytes    integer NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 4194304),
    sha256        bytea NOT NULL CHECK (octet_length(sha256) = 32),
    content_enc   bytea NOT NULL,                -- AES-256-GCM, associated data = document ID
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewed_by   uuid REFERENCES users (id),
    reject_reason text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (status = 'pending' OR reviewed_by IS NOT NULL),
    CHECK (status <> 'rejected' OR reject_reason IS NOT NULL)
);

CREATE TABLE accounts (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid REFERENCES users (id),   -- NULL only for the treasury
    account_number text NOT NULL UNIQUE CHECK (account_number ~ '^[0-9]{12}$'),
    handle         text UNIQUE,
    type           text NOT NULL CHECK (type IN ('savings', 'treasury')),
    balance_paise  bigint NOT NULL DEFAULT 0 CHECK (balance_paise >= 0 OR type = 'treasury'),
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen', 'closed')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK (type = 'treasury' OR (user_id IS NOT NULL AND handle IS NOT NULL))
);
CREATE UNIQUE INDEX accounts_one_treasury_idx ON accounts (type) WHERE type = 'treasury';

CREATE TABLE payees (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id    uuid NOT NULL REFERENCES users (id),
    payee_account_id uuid NOT NULL REFERENCES accounts (id),
    nickname         text NOT NULL CHECK (nickname ~ '^[A-Za-z0-9 ]{1,30}$'),
    status           text NOT NULL DEFAULT 'pending_otp'
                     CHECK (status IN ('pending_otp', 'cooling', 'active', 'removed')),
    active_at        timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (status NOT IN ('cooling', 'active') OR active_at IS NOT NULL)
);
CREATE UNIQUE INDEX payees_owner_account_idx ON payees (owner_user_id, payee_account_id)
    WHERE status <> 'removed';

CREATE TABLE payee_lookups (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id),
    account_id uuid NOT NULL REFERENCES accounts (id),
    token_hash bytea NOT NULL UNIQUE,            -- HMAC(TOKEN_HMAC_KEY, token)
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE transfers (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    reference       text NOT NULL UNIQUE CHECK (reference ~ '^TXN[A-Z2-7]{10}$'),
    kind            text NOT NULL CHECK (kind IN ('transfer', 'welcome_credit', 'cash_deposit')),
    from_account_id uuid NOT NULL REFERENCES accounts (id),
    to_account_id   uuid NOT NULL REFERENCES accounts (id),
    payee_id        uuid REFERENCES payees (id),
    initiated_by    uuid NOT NULL REFERENCES users (id),
    amount_paise    bigint NOT NULL CHECK (amount_paise > 0),
    remark          text NOT NULL DEFAULT '' CHECK (char_length(remark) <= 100),
    status          text NOT NULL CHECK (status IN (
                        'awaiting_pin', 'awaiting_otp', 'completed', 'held',
                        'rejected', 'cancelled', 'expired', 'failed')),
    hold_reason     text,
    idempotency_key uuid,
    expires_at      timestamptz,
    completed_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (initiated_by, idempotency_key),
    CHECK (from_account_id <> to_account_id),
    CHECK (kind <> 'transfer' OR (payee_id IS NOT NULL AND idempotency_key IS NOT NULL)),
    CHECK (status <> 'completed' OR completed_at IS NOT NULL),
    CHECK (status <> 'held' OR hold_reason IS NOT NULL)
);

-- Insert-only (sb_app has no UPDATE or DELETE). One debit and one credit per transfer.
CREATE TABLE ledger_entries (
    id                  bigserial PRIMARY KEY,
    transfer_id         uuid NOT NULL REFERENCES transfers (id),
    account_id          uuid NOT NULL REFERENCES accounts (id),
    amount_paise        bigint NOT NULL CHECK (amount_paise <> 0),   -- negative = debit
    balance_after_paise bigint NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (transfer_id, account_id)
);

CREATE TABLE staff_requests (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    type              text NOT NULL CHECK (type IN (
                          'freeze_account', 'unfreeze_account', 'cash_deposit', 'reset_authenticator')),
    target_user_id    uuid NOT NULL REFERENCES users (id),
    target_account_id uuid REFERENCES accounts (id),
    payload           jsonb NOT NULL DEFAULT '{}',
    reason            text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    status            text NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    maker_id          uuid NOT NULL REFERENCES users (id),
    checker_id        uuid REFERENCES users (id),
    decided_at        timestamptz,
    expires_at        timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CHECK (checker_id IS NULL OR checker_id <> maker_id),             -- maker-checker
    CHECK (status NOT IN ('approved', 'rejected') OR (checker_id IS NOT NULL AND decided_at IS NOT NULL))
);

CREATE TABLE notifications (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id),
    kind       text NOT NULL,
    title      text NOT NULL,
    body       text NOT NULL,
    read_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Insert-only, hash-chained: hash = HMAC(AUDIT_HMAC_KEY, prev_hash + canonical JSON of the entry).
CREATE TABLE audit_log (
    seq           bigserial PRIMARY KEY,
    actor_user_id uuid REFERENCES users (id),
    actor_role    text,
    category      text NOT NULL CHECK (category IN ('security', 'account', 'money', 'staff')),
    action        text NOT NULL,
    target_type   text,
    target_id     text,
    ip            inet,
    request_id    uuid,
    details       jsonb NOT NULL DEFAULT '{}',   -- never secrets
    prev_hash     bytea NOT NULL,
    hash          bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rate_limits (
    key          text NOT NULL,
    window_start timestamptz NOT NULL,
    count        integer NOT NULL CHECK (count > 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (key, window_start)
);

-- +goose Down
DROP TABLE rate_limits;
DROP TABLE audit_log;
DROP TABLE notifications;
DROP TABLE staff_requests;
DROP TABLE ledger_entries;
DROP TABLE transfers;
DROP TABLE payee_lookups;
DROP TABLE payees;
DROP TABLE accounts;
DROP TABLE kyc_documents;
DROP TABLE email_log;
DROP TABLE otp_challenges;
DROP TABLE login_events;
DROP TABLE user_sessions;
DROP TABLE devices;
DROP TABLE sessions;
DROP TABLE transaction_pins;
DROP TABLE recovery_codes;
DROP TABLE totp_credentials;
DROP TABLE users;
DROP EXTENSION IF EXISTS citext;
