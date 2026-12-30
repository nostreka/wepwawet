ALTER TABLE targets ADD COLUMN os TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN os_version TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN architecture TEXT NOT NULL DEFAULT '';

CREATE TABLE platform_instance (
    singleton            INTEGER PRIMARY KEY CHECK (singleton = 1),
    slug                 TEXT    NOT NULL UNIQUE,
    repository_id        INTEGER UNIQUE REFERENCES repositories(id),
    desired_revision_id  INTEGER,
    created_at           TEXT    NOT NULL
);

CREATE TABLE platform_revisions (
    id                INTEGER PRIMARY KEY,
    repository_id     INTEGER NOT NULL REFERENCES repositories(id),
    commit_sha        TEXT    NOT NULL,
    document_sha256   TEXT    NOT NULL,
    validation_detail TEXT    NOT NULL,
    submitted_at      TEXT    NOT NULL,
    UNIQUE (repository_id, commit_sha)
);

CREATE TABLE platform_resources (
    kind                TEXT    NOT NULL CHECK (kind IN ('host', 'module')),
    name                TEXT    NOT NULL,
    provider            TEXT    NOT NULL,
    adapter_contract    INTEGER NOT NULL,
    desired_state       TEXT    NOT NULL CHECK (desired_state IN ('active', 'retired')),
    provider_identity   TEXT,
    live_state          TEXT CHECK (live_state IN ('active', 'retired', 'purged')),
    observed_json       TEXT    NOT NULL DEFAULT '{}',
    desired_revision_id INTEGER NOT NULL REFERENCES platform_revisions(id),
    applied_revision_id INTEGER REFERENCES platform_revisions(id),
    retired_at          TEXT,
    purged_at           TEXT,
    PRIMARY KEY (kind, name)
);

CREATE TABLE platform_operations (
    id          TEXT    PRIMARY KEY,
    revision_id INTEGER NOT NULL REFERENCES platform_revisions(id),
    status      TEXT    NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE UNIQUE INDEX one_open_platform_apply
    ON platform_operations((1)) WHERE status = 'running';

CREATE TABLE platform_operation_steps (
    operation_id TEXT    NOT NULL REFERENCES platform_operations(id),
    position     INTEGER NOT NULL,
    resource     TEXT    NOT NULL,
    action       TEXT    NOT NULL,
    status       TEXT    NOT NULL CHECK (status IN ('pending', 'succeeded', 'failed')),
    detail       TEXT    NOT NULL DEFAULT '',
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (operation_id, position)
);
