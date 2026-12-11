-- SOAR response actions: proposed by a playbook (or an analyst), approved
-- or declined, picked up by the agent, finished with its result. Also the
-- command queue: an agent's commands are its rows in status 'approved'.
CREATE TABLE response_actions (
    id             UUID PRIMARY KEY,
    event_id       BIGINT REFERENCES events (id),
    alert_id       UUID,
    playbook_id    TEXT,
    playbook_title TEXT,
    agent_id       UUID        NOT NULL,
    hostname       TEXT        NOT NULL,
    -- ResponseAction as JSON, e.g. {"type":"block_ip","ip":"10.0.0.9","duration_secs":3600}
    action         JSONB       NOT NULL,
    -- action's target as text (the IP), for duplicate checks
    target         TEXT        NOT NULL,
    status         TEXT        NOT NULL,
    reason         TEXT        NOT NULL,
    proposed_at    TIMESTAMPTZ NOT NULL,
    decided_by     TEXT,
    decided_at     TIMESTAMPTZ,
    sent_at        TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    -- agent's own words about the result
    detail         TEXT,
    -- a block in force ends here (the host firewall lifts it by itself)
    active_until   TIMESTAMPTZ,
    -- set on a block when its unblock succeeded
    released_at    TIMESTAMPTZ,
    -- an unblock points at the block it lifts
    parent_id      UUID
);

CREATE INDEX response_actions_queue ON response_actions (agent_id, status);
CREATE INDEX response_actions_event ON response_actions (event_id);
CREATE INDEX response_actions_recent ON response_actions (proposed_at DESC);

-- Agents say in their heartbeat whether they run response commands.
ALTER TABLE agents ADD COLUMN response BOOLEAN NOT NULL DEFAULT false;
