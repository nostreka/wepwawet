-- A target is a logical machine; each execution boundary beneath it enrolls
-- separately with its own identity, capability set, operation lane and local
-- journal. The system executor stays the target row itself, so nothing that is
-- enrolled today changes.
CREATE TABLE executors (
    target_id      TEXT NOT NULL REFERENCES targets (id),
    id             TEXT NOT NULL,
    kind           TEXT NOT NULL,
    os_subject     TEXT NOT NULL,
    capabilities   TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    enrolled_at    TEXT,
    cert_serial    TEXT,
    cert_not_after TEXT,
    last_seen_at   TEXT,
    os             TEXT NOT NULL DEFAULT '',
    os_version     TEXT NOT NULL DEFAULT '',
    architecture   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (target_id, id)
);

-- A grant binds enrollment to the exact target and executor. An empty executor
-- is the system executor, which is what every existing token means.
ALTER TABLE enrollment_tokens ADD COLUMN executor_id TEXT NOT NULL DEFAULT '';

-- Operations are claimed per lane, so a user executor's work never waits
-- behind the machine's own system step.
ALTER TABLE operations ADD COLUMN executor_id TEXT NOT NULL DEFAULT '';

-- One typed host-application installation: the deployment selects application
-- and placement, Wepwawet resolves the exact artifact revision, and the
-- selected live revision is recorded separately from the observed running one.
CREATE TABLE installations (
    deployment_id   INTEGER NOT NULL REFERENCES deployments (id),
    name            TEXT NOT NULL,
    application     TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    executor_id     TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('active', 'retired')),
    family          TEXT NOT NULL DEFAULT '',
    variant         TEXT NOT NULL DEFAULT '',
    desired_version TEXT NOT NULL DEFAULT '',
    desired_digest  TEXT NOT NULL DEFAULT '',
    desired_at      TEXT,
    live_version    TEXT NOT NULL DEFAULT '',
    live_digest     TEXT NOT NULL DEFAULT '',
    live_at         TEXT,
    running_version TEXT NOT NULL DEFAULT '',
    observed_at     TEXT,
    PRIMARY KEY (deployment_id, name)
);

CREATE INDEX installations_placement ON installations (target_id, executor_id);
CREATE INDEX installations_stream ON installations (family, variant);
