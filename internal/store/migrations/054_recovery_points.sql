-- One Wepwawet recovery point is one fixed capture. The point row carries the
-- shared identity and the capture fingerprint; the destination rows carry the
-- independent facts beneath it, one per repository the capture was written to.
--
-- The two are separate tables on purpose. A capture that reached only one
-- destination still records that destination's snapshot, so the surviving copy
-- is never lost together with its failed peer, and no single column can ever
-- claim two copies exist.
CREATE TABLE recovery_points (
    point_id     TEXT PRIMARY KEY,
    target_id    TEXT NOT NULL,
    source       TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    -- The canonical content-and-metadata fingerprint of the captured tree.
    -- Empty means the broker could not prove one fixed capture, so nothing may
    -- be verified against this point.
    digest       TEXT NOT NULL DEFAULT '',
    files        INTEGER NOT NULL DEFAULT 0,
    bytes        INTEGER NOT NULL DEFAULT 0,
    category     TEXT NOT NULL DEFAULT '',
    started_at   TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    recorded_at  TEXT NOT NULL
);

CREATE TABLE recovery_point_destinations (
    point_id    TEXT NOT NULL REFERENCES recovery_points(point_id),
    destination TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    snapshot_id TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    -- Written only by a restore that read this point back from this repository
    -- alone and reproduced the point's capture fingerprint.
    verified_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (point_id, destination)
);
