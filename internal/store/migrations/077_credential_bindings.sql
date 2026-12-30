CREATE TABLE credential_bindings (
    deployment_id INTEGER NOT NULL,
    name          TEXT NOT NULL,
    binding       TEXT NOT NULL,
    owner         TEXT NOT NULL,
    target_id     TEXT NOT NULL,
    executor_id   TEXT NOT NULL,
    state         TEXT NOT NULL DEFAULT 'active',
    consumer_unit TEXT NOT NULL DEFAULT '',
    consumer_service TEXT NOT NULL DEFAULT '',
    consumer_target TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (deployment_id, name),
    UNIQUE (target_id, executor_id, binding),
    FOREIGN KEY (deployment_id) REFERENCES deployments(id)
);

ALTER TABLE ssh_subject_bindings RENAME TO ssh_subject_bindings_v1;

CREATE TABLE ssh_subject_bindings (
    target_id               TEXT NOT NULL,
    executor_id             TEXT NOT NULL,
    binding                 TEXT NOT NULL,
    owner                   TEXT NOT NULL DEFAULT '',
    desired_policy_digest   TEXT NOT NULL,
    live_policy_digest      TEXT NOT NULL DEFAULT '',
    observed_policy_digest  TEXT NOT NULL DEFAULT '',
    key_fingerprint         TEXT NOT NULL DEFAULT '',
    ca_fingerprint          TEXT NOT NULL DEFAULT '',
    serial                  TEXT NOT NULL DEFAULT '',
    key_id                  TEXT NOT NULL DEFAULT '',
    principal               TEXT NOT NULL DEFAULT '',
    permissions             TEXT NOT NULL DEFAULT '',
    valid_after             TEXT NOT NULL DEFAULT '',
    valid_before            TEXT NOT NULL DEFAULT '',
    materialized_path       TEXT NOT NULL DEFAULT '',
    phase                   TEXT NOT NULL DEFAULT 'desired',
    removed_at              TEXT,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    PRIMARY KEY (target_id, executor_id, binding),
    FOREIGN KEY (target_id, executor_id) REFERENCES executors (target_id, id)
);

INSERT INTO ssh_subject_bindings (
    target_id, executor_id, binding, desired_policy_digest, live_policy_digest,
    observed_policy_digest, key_fingerprint, ca_fingerprint, serial, key_id,
    principal, permissions, valid_after, valid_before, materialized_path, phase,
    removed_at, created_at, updated_at
)
SELECT target_id, executor_id, 'ssh-infra-admin', desired_policy_digest,
    live_policy_digest, observed_policy_digest, key_fingerprint, ca_fingerprint,
    serial, key_id, principal, permissions, valid_after, valid_before,
    materialized_path, phase, removed_at, created_at, updated_at
FROM ssh_subject_bindings_v1;

DROP TABLE ssh_subject_bindings_v1;
