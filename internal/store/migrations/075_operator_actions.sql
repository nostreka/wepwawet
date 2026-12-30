CREATE TABLE operator_action_reviews (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('unit.activate', 'installation.activate', 'backup.run')),
    subject         TEXT NOT NULL,
    request_json    TEXT NOT NULL CHECK (json_valid(request_json)),
    guard_json      TEXT NOT NULL CHECK (json_valid(guard_json)),
    identities_json TEXT NOT NULL CHECK (json_valid(identities_json)),
    effects_json    TEXT NOT NULL CHECK (json_valid(effects_json)),
    blockers_json   TEXT NOT NULL CHECK (json_valid(blockers_json)),
    created_at      TEXT NOT NULL
);

CREATE TABLE operator_action_submissions (
    id           TEXT PRIMARY KEY,
    review_id    TEXT NOT NULL UNIQUE REFERENCES operator_action_reviews(id),
    status       TEXT NOT NULL CHECK (status IN ('preparing', 'queued', 'failed')),
    operation_id TEXT NOT NULL DEFAULT '',
    run_id       TEXT NOT NULL DEFAULT '',
    failure      TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    CHECK (operation_id = '' OR run_id = ''),
    CHECK (status <> 'queued' OR operation_id <> '' OR run_id <> ''),
    CHECK (status <> 'failed' OR failure <> '')
);

CREATE INDEX operator_action_submissions_by_operation
    ON operator_action_submissions (operation_id) WHERE operation_id <> '';
CREATE INDEX operator_action_submissions_by_run
    ON operator_action_submissions (run_id) WHERE run_id <> '';
