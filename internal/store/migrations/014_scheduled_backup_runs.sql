-- Latest reported state of each scheduled backup run. One row per run identity:
-- primary facts are immutable once reported and the mirror outcome converges
-- monotonically, so a replay is a no-op and a late mirror can only improve.
-- Value-free: logical identities, timings and outcomes with bounded categories.
CREATE TABLE scheduled_backup_runs (
    run_id           TEXT PRIMARY KEY,
    target_id        TEXT NOT NULL,
    deployment       TEXT NOT NULL,
    unit             TEXT NOT NULL,
    backup_id        TEXT NOT NULL,
    volume           TEXT NOT NULL,
    policy           TEXT NOT NULL,
    consistency      TEXT NOT NULL,
    desired_sha      TEXT NOT NULL DEFAULT '',
    nominal_at       TEXT NOT NULL,
    timing           TEXT NOT NULL CHECK (timing IN ('on-time', 'delayed')),
    started_at       TEXT NOT NULL,
    completed_at     TEXT NOT NULL,
    primary_outcome  TEXT NOT NULL CHECK (primary_outcome IN ('succeeded', 'failed')),
    primary_category TEXT NOT NULL DEFAULT '',
    mirror_outcome   TEXT NOT NULL CHECK (mirror_outcome IN ('pending', 'succeeded', 'failed', 'not-run')),
    mirror_category  TEXT NOT NULL DEFAULT '',
    reported_at      TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

-- Status reads the latest run of one declaration.
CREATE INDEX scheduled_backup_runs_by_declaration
    ON scheduled_backup_runs (deployment, unit, backup_id, completed_at DESC);
