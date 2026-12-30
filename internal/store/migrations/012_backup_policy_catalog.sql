-- Singleton active backup-policy catalog. content_digest is the canonical
-- hash of revision + policies; source_revision is the infrastructure git commit
-- the operator reconciled from. No raw YAML is stored.
CREATE TABLE backup_policy_catalog (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    revision        INTEGER NOT NULL,
    content_digest  TEXT    NOT NULL,
    source_revision TEXT    NOT NULL,
    applied_at      TEXT    NOT NULL
);

-- Value-free rows for each named policy in the active catalog.
CREATE TABLE backup_policies (
    name                     TEXT    PRIMARY KEY,
    kind                     TEXT    NOT NULL,
    archive_schedule         TEXT    NOT NULL,
    archive_randomized_delay TEXT    NOT NULL,
    mirror_schedule          TEXT    NOT NULL,
    mirror_randomized_delay  TEXT    NOT NULL,
    retention_hourly         INTEGER NOT NULL,
    retention_daily          INTEGER NOT NULL,
    retention_weekly         INTEGER NOT NULL,
    retention_monthly        INTEGER NOT NULL,
    check_repository         TEXT    NOT NULL,
    check_archives           TEXT    NOT NULL,
    destination_primary      TEXT    NOT NULL,
    destination_mirror       TEXT    NOT NULL
);
