-- Value-free catalog of concrete secret instances. authority_version is the
-- generation OpenBao currently holds; live_version is the generation the unit
-- has materialized and returned healthy on. No value ever lands here.
--
-- One row per materializing unit. A deployment-scoped declaration shares one
-- authority path across its units, so its rows repeat the same
-- authority_version while each unit advances live_version on its own.
CREATE TABLE secret_instances (
    deployment_id     INTEGER NOT NULL REFERENCES deployments(id),
    secret_id         TEXT    NOT NULL,
    scope             TEXT    NOT NULL CHECK (scope IN ('deployment', 'unit')),
    unit              TEXT    NOT NULL,
    authority_version INTEGER NOT NULL,
    live_version      INTEGER,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    PRIMARY KEY (deployment_id, secret_id, unit)
);
