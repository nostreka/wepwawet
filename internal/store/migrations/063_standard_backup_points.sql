-- The backend-neutral application backup contract replaces the legacy
-- policy, primary/mirror runs and broker-reported repository addresses as one
-- atomic state change. Old executable coverage is intentionally not translated
-- into `standard`: the owning deployment must be accepted with that explicit
-- intent.
DELETE FROM deployment_backups WHERE policy != 'none';
DELETE FROM backup_policy_catalog;
UPDATE targets SET backup_primary = '', backup_mirror = '';

DROP TABLE backup_policies;
CREATE TABLE backup_policies (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL
);

CREATE TABLE backup_policy_captures (
    policy_name      TEXT NOT NULL REFERENCES backup_policies(name) ON DELETE CASCADE,
    capture_name     TEXT NOT NULL,
    schedule         TEXT NOT NULL,
    randomized_delay TEXT NOT NULL,
    destinations     TEXT NOT NULL,
    PRIMARY KEY (policy_name, capture_name)
);

CREATE TABLE backup_policy_retention (
    policy_name TEXT NOT NULL REFERENCES backup_policies(name) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    six_hourly  INTEGER NOT NULL,
    daily       INTEGER NOT NULL,
    monthly     INTEGER NOT NULL,
    PRIMARY KEY (policy_name, destination)
);

DROP TABLE scheduled_backup_runs;

-- One immutable application capture. Manual and scheduled paths both write the
-- same point shape; the scheduled fields are empty for a manual point.
CREATE TABLE backup_points (
    point_id      TEXT PRIMARY KEY,
    target_id     TEXT NOT NULL,
    deployment    TEXT NOT NULL,
    unit          TEXT NOT NULL,
    backup_id     TEXT NOT NULL,
    volume        TEXT NOT NULL,
    source_database TEXT NOT NULL DEFAULT '',
    policy        TEXT NOT NULL,
    desired_sha   TEXT NOT NULL DEFAULT '',
    run_kind      TEXT NOT NULL CHECK (run_kind IN ('manual', 'scheduled')),
    nominal_at    TEXT NOT NULL DEFAULT '',
    timing        TEXT NOT NULL DEFAULT '' CHECK (timing IN ('', 'on-time', 'delayed')),
    outcome       TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    category      TEXT NOT NULL DEFAULT '',
    started_at    TEXT NOT NULL,
    completed_at  TEXT NOT NULL,
    recorded_at   TEXT NOT NULL
);

CREATE TABLE backup_point_destinations (
    point_id    TEXT NOT NULL REFERENCES backup_points(point_id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    destination TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    snapshot    TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (point_id, destination),
    UNIQUE (point_id, position)
);

CREATE INDEX backup_points_by_declaration
    ON backup_points (deployment, unit, backup_id, completed_at DESC);
