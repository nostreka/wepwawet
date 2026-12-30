-- A fleet reader is one attached deployment allowed to read the value-free
-- fleet projection by presenting one of its own declared, generated,
-- deployment-scoped passwords. The row holds no credential: a presented bearer
-- is verified against that secret's current authority generation, so delivery
-- and rotation remain ordinary declared-secret work.
CREATE TABLE fleet_readers (
    deployment_id INTEGER PRIMARY KEY REFERENCES deployments (id),
    secret_id     TEXT NOT NULL,
    granted_at    TEXT NOT NULL
);
