-- Last observed infrastructure main projection from the controller. No shell
-- commands, command output or credential bindings cross this boundary.
CREATE TABLE infra_catalog (
    id INTEGER PRIMARY KEY CHECK(id=1),
    catalog TEXT NOT NULL,
    observed_at TEXT NOT NULL
);

CREATE TABLE infra_reviews (
    id TEXT PRIMARY KEY,
    request TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    operation_id TEXT UNIQUE REFERENCES operations(id)
);

-- CLI receipts are observations, never queued operations. A redelivery
-- identifies the same receipt only within the reporting boundary.
CREATE TABLE infra_events (
    target_id TEXT NOT NULL,
    executor_id TEXT NOT NULL,
    id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    event TEXT NOT NULL,
    PRIMARY KEY (target_id,executor_id,id)
);
CREATE INDEX infra_events_started ON infra_events(started_at);
