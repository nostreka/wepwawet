-- Platform foundations and the recovery seed become ordinary backup points.
-- The separate recovery-point and seed-capsule models are removed; recorded
-- captures of the retired vocabulary are not translated, because their Kopia
-- snapshots stay discoverable in the repositories by their own tags and the
-- recovery roots that were activated against them keep their own rows.
DROP TABLE recovery_point_tree_snapshots;
DROP TABLE recovery_point_components;
DROP TABLE recovery_point_destinations;
DROP TABLE recovery_points;
DROP TABLE recovery_seed_capsules;
DROP TABLE recovery_seed_components;
DROP TABLE recovery_seed_assemblies;

-- A point names either deployment coverage or one platform source.
ALTER TABLE backup_points ADD COLUMN source TEXT NOT NULL DEFAULT '';
-- A recovery-seed point records the generation it published and the digests
-- a printed recovery sheet is bound to.
ALTER TABLE backup_points ADD COLUMN generation TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_points ADD COLUMN manifest_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_points ADD COLUMN root_of_trust_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_points ADD COLUMN synthetic INTEGER NOT NULL DEFAULT 0;
-- Written only by a read-back that materialized this point from this
-- repository alone and passed the source-specific proof.
ALTER TABLE backup_point_destinations ADD COLUMN verified_at TEXT NOT NULL DEFAULT '';

-- Application-consistent artifacts inside a foundation or seed point.
CREATE TABLE backup_point_components (
    point_id     TEXT NOT NULL REFERENCES backup_points(point_id) ON DELETE CASCADE,
    position     INTEGER NOT NULL,
    component    TEXT NOT NULL,
    format       TEXT NOT NULL,
    artifact     TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    captured_at  TEXT NOT NULL DEFAULT '',
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    sha256       TEXT NOT NULL DEFAULT '',
    validation   TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (point_id, component),
    UNIQUE (point_id, position)
);

-- The foundation points a recovery-seed point was assembled from.
CREATE TABLE backup_point_references (
    point_id        TEXT NOT NULL REFERENCES backup_points(point_id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    reference_point TEXT NOT NULL,
    PRIMARY KEY (point_id, source)
);

CREATE INDEX backup_points_by_source
    ON backup_points (source, completed_at DESC);
