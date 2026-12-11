-- Normalized logs. Key columns are copied out of the record for filtering;
-- `doc` holds the whole LogRecord as JSON so nothing is lost.
-- Applied at startup with CREATE ... IF NOT EXISTS.
CREATE TABLE IF NOT EXISTS logs
(
    id          UUID,
    ts          DateTime64(6, 'UTC'),
    ingested_at DateTime64(6, 'UTC'),
    agent_id    UUID,
    dataset     LowCardinality(String),
    host_name   LowCardinality(String),
    action      LowCardinality(String),
    outcome     LowCardinality(String),
    user_name   String,
    source_ip   String,
    original    String CODEC(ZSTD(3)),
    doc         String CODEC(ZSTD(3))
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (host_name, ts)
TTL toDateTime(ts) + INTERVAL {retention_days} DAY
