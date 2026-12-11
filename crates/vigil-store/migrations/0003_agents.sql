-- One row per agent, updated by its heartbeat every minute.
CREATE TABLE agents (
    agent_id       UUID PRIMARY KEY,
    hostname       TEXT        NOT NULL,
    version        TEXT        NOT NULL,
    os             TEXT        NOT NULL,
    datasets       TEXT[]      NOT NULL,
    spool_pending  BIGINT      NOT NULL,
    started_at     TIMESTAMPTZ NOT NULL,
    first_seen     TIMESTAMPTZ NOT NULL,
    last_heartbeat TIMESTAMPTZ NOT NULL
);
