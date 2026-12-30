-- An accepted worker omission is retirement intent. Keep its execution
-- checkpoint after credential cleanup so ordinary reconciliation cannot revive it.
CREATE TABLE onedev_worker_retirements (
    target_id TEXT PRIMARY KEY REFERENCES targets(id),
    revision_sha TEXT NOT NULL,
    forge_agent_id INTEGER NOT NULL DEFAULT 0,
    runtime_operation_id TEXT REFERENCES operations(id),
    completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1))
);
