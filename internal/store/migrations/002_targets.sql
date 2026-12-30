CREATE TABLE targets (
    id            TEXT PRIMARY KEY,
    capabilities  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    enrolled_at   TEXT,
    cert_serial   TEXT,
    cert_not_after TEXT,
    last_seen_at  TEXT
);

CREATE TABLE enrollment_tokens (
    id          TEXT PRIMARY KEY,
    target_id   TEXT NOT NULL REFERENCES targets(id),
    verifier    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE operations (
    id         TEXT PRIMARY KEY,
    target_id  TEXT NOT NULL REFERENCES targets(id),
    type       TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE steps (
    operation_id TEXT NOT NULL REFERENCES operations(id),
    step_key     TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    result       TEXT,
    delivered_at TEXT,
    completed_at TEXT,
    PRIMARY KEY (operation_id, step_key)
);

CREATE INDEX steps_status ON steps (status);
CREATE INDEX operations_target_status ON operations (target_id, status);
