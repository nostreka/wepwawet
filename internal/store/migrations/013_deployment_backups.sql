-- Value-free backup coverage of the current desired revision: one row per
-- declaration, replaced completely whenever a revision is accepted. No history,
-- no executor configuration, no rendered volume name or host path.
--
-- policy is a catalog policy name or the explicit no-backup decision 'none',
-- which carries an empty consistency because it executes nothing. Catalog
-- membership is checked inside the accepting transaction against the applied
-- backup_policies rows rather than by a foreign key, because 'none' has no row
-- and a catalog replacement must not rewrite deployment desired state.
CREATE TABLE deployment_backups (
    deployment_id INTEGER NOT NULL REFERENCES deployments(id),
    backup_id     TEXT    NOT NULL,
    source_volume TEXT    NOT NULL,
    policy        TEXT    NOT NULL,
    consistency   TEXT    NOT NULL DEFAULT '',
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL,
    PRIMARY KEY (deployment_id, backup_id)
);

-- One declaration per durable volume, enforced by the store as well as CI.
CREATE UNIQUE INDEX deployment_backups_volume
    ON deployment_backups (deployment_id, source_volume);
