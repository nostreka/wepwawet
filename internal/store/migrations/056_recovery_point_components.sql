-- Application-consistent artifacts inside a recovery point. Capture metadata
-- is immutable with the point; restore validation remains on the durable
-- recovery.restore operation that performed it.
CREATE TABLE recovery_point_components (
    point_id     TEXT NOT NULL REFERENCES recovery_points(point_id),
    component    TEXT NOT NULL,
    format       TEXT NOT NULL,
    artifact     TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    captured_at  TEXT NOT NULL DEFAULT '',
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    sha256       TEXT NOT NULL DEFAULT '',
    validation   TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (point_id, component)
);
