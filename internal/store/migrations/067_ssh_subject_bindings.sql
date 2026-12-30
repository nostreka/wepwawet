-- SSH operator credentials are executor-local keypairs with short-lived user
-- certificates. Central state keeps only desired/live/observed policy and
-- certificate metadata; private keys and signed certificate bodies never
-- enter SQLite or durable operation payloads.
CREATE TABLE ssh_subject_bindings (
    target_id               TEXT NOT NULL,
    executor_id             TEXT NOT NULL,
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
    PRIMARY KEY (target_id, executor_id),
    FOREIGN KEY (target_id, executor_id) REFERENCES executors (target_id, id)
);
