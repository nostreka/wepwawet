-- A deployment may opt a unit into one compiled platform secret without
-- owning or importing the authority object. This table tracks only the alias
-- and desired/live generations; values stay in OpenBao and poll responses.
CREATE TABLE global_secret_unit_bindings (
    deployment_id     INTEGER NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    unit              TEXT    NOT NULL,
    alias             TEXT    NOT NULL,
    global_secret_id  TEXT    NOT NULL REFERENCES platform_secrets(secret_id),
    authority_version INTEGER NOT NULL,
    live_version      INTEGER,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    PRIMARY KEY (deployment_id, unit, alias)
);

CREATE INDEX global_secret_unit_bindings_by_secret
    ON global_secret_unit_bindings (global_secret_id, deployment_id, unit);
