-- One row per change to an event: created, alert added, status, owner,
-- notes, closing. Shown as the event's history.
CREATE TABLE event_activities (
    id        BIGSERIAL PRIMARY KEY,
    event_id  BIGINT      NOT NULL REFERENCES events (id),
    at        TIMESTAMPTZ NOT NULL,
    actor     TEXT        NOT NULL,
    kind      TEXT        NOT NULL,
    message   TEXT        NOT NULL
);
CREATE INDEX event_activities_event ON event_activities (event_id, at);
