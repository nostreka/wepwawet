-- IAM adapter catalog: provider object identities and PAT generations.
-- Token ids are the only official PAT identifier; PATs have no name field.
CREATE TABLE iam_projects (
    consumer_deployment TEXT NOT NULL PRIMARY KEY,
    project_id          TEXT NOT NULL,
    organization_id     TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE iam_applications (
    consumer_deployment TEXT NOT NULL,
    consumer_unit       TEXT NOT NULL,
    alias               TEXT NOT NULL,
    project_id          TEXT NOT NULL,
    application_id      TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    PRIMARY KEY (consumer_deployment, consumer_unit, alias)
);

CREATE TABLE iam_pat_generations (
    deployment TEXT NOT NULL,
    unit       TEXT NOT NULL,
    alias      TEXT NOT NULL,
    generation TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    token_id   TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (deployment, unit, alias, generation)
);

CREATE INDEX iam_pat_user ON iam_pat_generations (user_id);

-- Consumer-declared OIDC client parameters travel with the import declaration.
ALTER TABLE secret_declarations ADD COLUMN confidential INTEGER NOT NULL DEFAULT 0;
ALTER TABLE secret_declarations ADD COLUMN redirect TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN post_logout TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN roles TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN system_user TEXT NOT NULL DEFAULT '';
