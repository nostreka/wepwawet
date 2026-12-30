-- One seed assembly is one attempt to select a new local generation. The row
-- carries the generation only when the whole generation validated and was
-- selected; a failed attempt keeps its component rows so the stale part is
-- visible while the previously selected generation stays untouched.
CREATE TABLE recovery_seed_assemblies (
    operation_id    TEXT PRIMARY KEY,
    target_id       TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    generation      TEXT NOT NULL DEFAULT '',
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    -- The digest of the artifact, bootstrap and sealed closure. A change here
    -- is what publishes a capsule ahead of the hourly cadence.
    closure_sha256  TEXT NOT NULL DEFAULT '',
    synthetic       INTEGER NOT NULL DEFAULT 0,
    files           INTEGER NOT NULL DEFAULT 0,
    bytes           INTEGER NOT NULL DEFAULT 0,
    onedev_point    TEXT NOT NULL DEFAULT '',
    category        TEXT NOT NULL DEFAULT '',
    started_at      TEXT NOT NULL,
    completed_at    TEXT NOT NULL,
    recorded_at     TEXT NOT NULL
);

CREATE TABLE recovery_seed_components (
    operation_id TEXT NOT NULL REFERENCES recovery_seed_assemblies(operation_id),
    component    TEXT NOT NULL,
    format       TEXT NOT NULL,
    artifact     TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    captured_at  TEXT NOT NULL DEFAULT '',
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    sha256       TEXT NOT NULL DEFAULT '',
    validation   TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (operation_id, component)
);

-- One capsule row per destination per publication. A destination is written
-- only when its repository returned the manifest that went in; the peer's row
-- is independent, so a capsule that reached one repository is never lost with
-- its failed peer and no column can claim two copies.
CREATE TABLE recovery_seed_capsules (
    operation_id    TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    generation      TEXT NOT NULL,
    destination     TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    snapshot_id     TEXT NOT NULL DEFAULT '',
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    -- The closure the publication was about, on both outcomes, so the control
    -- plane can tell a promoted closure from a fresh one without the seed.
    closure_sha256  TEXT NOT NULL DEFAULT '',
    category        TEXT NOT NULL DEFAULT '',
    published_at    TEXT NOT NULL,
    -- Written only by a seed restore that read this generation back from this
    -- repository alone into an ordinary directory matching its manifest.
    verified_at     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (operation_id, destination)
);
