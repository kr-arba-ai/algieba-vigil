-- Local accounts, login sessions and an audit trail of auth events.
-- Passwords are argon2id PHC strings; sessions store only SHA-256 of the
-- cookie token, so reading this table does not let anyone reuse a session.

CREATE TABLE users (
    id                  BIGSERIAL PRIMARY KEY,
    login               TEXT        NOT NULL UNIQUE,
    display_name        TEXT        NOT NULL,
    password_hash       TEXT        NOT NULL,
    role                TEXT        NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    active              BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    password_changed_at TIMESTAMPTZ NOT NULL,
    last_login_at       TIMESTAMPTZ
);

CREATE TABLE sessions (
    token_hash  BYTEA       PRIMARY KEY,
    user_id     BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    ip          TEXT        NOT NULL,
    user_agent  TEXT        NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE auth_audit (
    id       BIGSERIAL PRIMARY KEY,
    at       TIMESTAMPTZ NOT NULL,
    -- login as typed (may not exist), and the account it resolved to
    login    TEXT        NOT NULL,
    user_id  BIGINT      REFERENCES users (id) ON DELETE SET NULL,
    -- who did it, for admin actions on other accounts
    actor    TEXT        NOT NULL,
    kind     TEXT        NOT NULL,
    ip       TEXT        NOT NULL,
    detail   TEXT        NOT NULL
);
CREATE INDEX auth_audit_at ON auth_audit (at DESC);
