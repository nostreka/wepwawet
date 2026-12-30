-- Agent installations may request closed credentials owned by their enrolled
-- OS subject. The declaration stays on the installation while the generated
-- credential is shared by every active consumer on the same executor.
ALTER TABLE installations ADD COLUMN requested_bindings TEXT NOT NULL DEFAULT '[]';

CREATE TABLE subject_bindings (
    target_id                   TEXT NOT NULL,
    executor_id                 TEXT NOT NULL,
    binding                     TEXT NOT NULL,
    authority_path              TEXT NOT NULL,
    authority_version           INTEGER NOT NULL DEFAULT 0,
    live_version                INTEGER NOT NULL DEFAULT 0,
    token_id                    INTEGER NOT NULL DEFAULT 0,
    token_name                  TEXT NOT NULL,
    sequence                    INTEGER NOT NULL DEFAULT 1,
    phase                       TEXT NOT NULL DEFAULT 'issuing',
    pending_token_id            INTEGER,
    pending_token_name          TEXT NOT NULL DEFAULT '',
    previous_token_id           INTEGER,
    previous_authority_version  INTEGER,
    revoked_at                  TEXT,
    removed_at                  TEXT,
    created_at                  TEXT NOT NULL,
    updated_at                  TEXT NOT NULL,
    PRIMARY KEY (target_id, executor_id, binding),
    FOREIGN KEY (target_id, executor_id) REFERENCES executors (target_id, id)
);

CREATE TABLE subject_binding_controller_lock (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    holder      TEXT NOT NULL DEFAULT '',
    expires_at  TEXT NOT NULL DEFAULT ''
);
INSERT INTO subject_binding_controller_lock (id) VALUES (1);
