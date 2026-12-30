CREATE TABLE unit_delivery (
    unit_id INTEGER PRIMARY KEY REFERENCES units(id) ON DELETE CASCADE,
    desired_sha TEXT NOT NULL,
    live_sha TEXT NOT NULL,
    desired_digest TEXT NOT NULL,
    live_digest TEXT NOT NULL,
    problem TEXT NOT NULL DEFAULT ''
);

-- The effective digest an activation delivers. attempt_id names an operation or
-- a fleet run, and the row is written in the transaction that queues it.
-- Attempts queued without it keep their history and have no digest.
CREATE TABLE unit_delivery_attempts (
    attempt_id TEXT PRIMARY KEY,
    digest TEXT NOT NULL
);
