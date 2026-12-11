-- Aegis rule switches. A rule without a row is on; only changes are stored,
-- so new rule files start enabled.
CREATE TABLE rule_settings (
    rule_id     TEXT PRIMARY KEY,
    enabled     BOOLEAN     NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  TEXT        NOT NULL
);

CREATE INDEX alerts_rule_id ON alerts (rule_id, detected_at DESC);
