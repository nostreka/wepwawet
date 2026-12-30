CREATE TABLE deployments (
    id                  INTEGER PRIMARY KEY,
    name                TEXT    NOT NULL UNIQUE,
    desired_revision_id INTEGER REFERENCES deployment_revisions(id),
    created_at          TEXT    NOT NULL
);

-- One deployment repository per deployment. The row carries the token verifier
-- and lifecycle metadata only; the retrievable value lives in OpenBao at
-- authority_path and in the forge job secret.
CREATE TABLE repositories (
    id               INTEGER PRIMARY KEY,
    deployment_id    INTEGER NOT NULL UNIQUE REFERENCES deployments(id),
    forge            TEXT    NOT NULL,
    project_path     TEXT    NOT NULL UNIQUE,
    project_id       INTEGER NOT NULL,
    default_branch   TEXT    NOT NULL,
    token_id         TEXT    NOT NULL UNIQUE,
    token_verifier   TEXT    NOT NULL,
    token_authority  TEXT    NOT NULL,
    token_issued_at  TEXT    NOT NULL,
    created_at       TEXT    NOT NULL
);

CREATE TABLE deployment_revisions (
    id                INTEGER PRIMARY KEY,
    deployment_id     INTEGER NOT NULL REFERENCES deployments(id),
    commit_sha        TEXT    NOT NULL,
    document_sha256   TEXT    NOT NULL,
    validation_status TEXT    NOT NULL CHECK (validation_status IN ('valid', 'invalid')),
    validation_detail TEXT    NOT NULL,
    submitted_at      TEXT    NOT NULL,
    UNIQUE (deployment_id, commit_sha)
);

-- A unit's live revision is NULL until a target activates it. Slice 1 has no
-- target enrollment, so every unit records an explicitly absent live SHA.
CREATE TABLE units (
    id               INTEGER PRIMARY KEY,
    deployment_id    INTEGER NOT NULL REFERENCES deployments(id),
    name             TEXT    NOT NULL,
    target           TEXT    NOT NULL,
    live_revision_id INTEGER REFERENCES deployment_revisions(id),
    UNIQUE (deployment_id, name)
);
