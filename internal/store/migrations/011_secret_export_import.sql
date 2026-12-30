-- Source and export metadata on the value-free declaration catalog. Imports
-- keep the producer's scope once the grant is accepted so cardinality stays
-- readable without a second map; export_* is NULL when the resource is private.
ALTER TABLE secret_declarations ADD COLUMN source TEXT NOT NULL DEFAULT 'generated'
    CHECK (source IN ('generated', 'import'));
ALTER TABLE secret_declarations ADD COLUMN export_protected INTEGER;
ALTER TABLE secret_declarations ADD COLUMN export_locality TEXT;
ALTER TABLE secret_declarations ADD COLUMN import_id TEXT;

-- Value-free producer→consumer grant. The consumer creates and revokes it
-- through its own revisions. The composite FK ties the producer identity to the
-- declaration PK; consumer-side delete drops the grant before the alias, and
-- producer remove is refused while any grant remains.
CREATE TABLE secret_grants (
    consumer_deployment_id INTEGER NOT NULL REFERENCES deployments(id),
    consumer_alias         TEXT    NOT NULL,
    producer_deployment_id INTEGER NOT NULL,
    producer_secret_id     TEXT    NOT NULL,
    state                  TEXT    NOT NULL CHECK (state IN ('active', 'suspended')),
    created_at             TEXT    NOT NULL,
    updated_at             TEXT    NOT NULL,
    PRIMARY KEY (consumer_deployment_id, consumer_alias),
    FOREIGN KEY (producer_deployment_id, producer_secret_id)
        REFERENCES secret_declarations (deployment_id, secret_id)
);

CREATE INDEX secret_grants_by_producer
    ON secret_grants (producer_deployment_id, producer_secret_id);

-- Durable parent of one secret rotation. to_version is the single planned
-- generation (from_version+1). authority_unit is empty for deployment scope and
-- the concrete unit name for unit-scoped rotation (one unit, one path).
CREATE TABLE secret_rotations (
    id              TEXT PRIMARY KEY,
    deployment      TEXT    NOT NULL,
    secret_id       TEXT    NOT NULL,
    authority_unit  TEXT    NOT NULL DEFAULT '',
    from_version    INTEGER NOT NULL,
    to_version      INTEGER NOT NULL,
    status          TEXT    NOT NULL CHECK (status IN (
        'planned', 'activating', 'succeeded', 'failed'
    )),
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL
);

-- At most one non-terminal rotation per producer logical identity.
CREATE UNIQUE INDEX secret_rotations_open
    ON secret_rotations (deployment, secret_id)
    WHERE status IN ('planned', 'activating', 'failed');

-- One activation participant per deployment+unit. payload is the value-free
-- unit.activate bundle; operation_id links the live target step when queued.
CREATE TABLE secret_rotation_participants (
    rotation_id  TEXT    NOT NULL REFERENCES secret_rotations(id),
    deployment   TEXT    NOT NULL,
    unit         TEXT    NOT NULL,
    target_id    TEXT    NOT NULL,
    role         TEXT    NOT NULL CHECK (role IN ('producer', 'consumer')),
    status       TEXT    NOT NULL CHECK (status IN (
        'pending', 'queued', 'succeeded', 'failed', 'skipped'
    )),
    operation_id TEXT,
    payload      TEXT    NOT NULL,
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (rotation_id, deployment, unit)
);

CREATE INDEX secret_rotation_participants_by_target
    ON secret_rotation_participants (target_id, status);

CREATE INDEX secret_rotation_participants_by_operation
    ON secret_rotation_participants (operation_id);
