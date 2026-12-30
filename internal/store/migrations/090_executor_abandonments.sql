-- Value-free record of an offline executor whose retired material was
-- forgotten without an executor-run purge. It outlives the executor and target.
CREATE TABLE executor_abandonments (
    target_id         TEXT NOT NULL,
    executor_id       TEXT NOT NULL,
    abandoned_at      TEXT NOT NULL,
    last_seen_at      TEXT,
    installations     TEXT NOT NULL,
    credentials       TEXT NOT NULL,
    dropped_operations TEXT NOT NULL,
    target_forgotten  INTEGER NOT NULL CHECK (target_forgotten IN (0, 1)),
    PRIMARY KEY (target_id, executor_id, abandoned_at)
);
