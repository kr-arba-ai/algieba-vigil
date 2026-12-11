-- Events (grouped alerts) and alerts. Key columns for listing and joins;
-- `doc` is the full serialized struct from vigil-common.

CREATE TABLE events (
    id          BIGINT PRIMARY KEY,          -- EVT-0001 -> 1
    title       TEXT        NOT NULL,
    status      TEXT        NOT NULL,
    risk_score  SMALLINT    NOT NULL,
    group_key   TEXT        NOT NULL,
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL,
    doc         JSONB       NOT NULL
);
CREATE INDEX events_last_seen ON events (last_seen DESC);

CREATE TABLE alerts (
    id          UUID PRIMARY KEY,
    event_id    BIGINT      NOT NULL REFERENCES events (id),
    rule_id     TEXT        NOT NULL,
    level       TEXT        NOT NULL,
    group_key   TEXT        NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    doc         JSONB       NOT NULL
);
CREATE INDEX alerts_event_id ON alerts (event_id);
CREATE INDEX alerts_detected_at ON alerts (detected_at DESC);
