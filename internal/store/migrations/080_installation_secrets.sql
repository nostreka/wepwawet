-- An application installation may bind local aliases to supplied passwords of
-- its deployment. The declaration stays on the installation; delivery state is
-- value-free readback of the alias set the executor last selected.
ALTER TABLE installations ADD COLUMN requested_secrets TEXT NOT NULL DEFAULT '{}';

CREATE TABLE installation_secrets (
    deployment      TEXT NOT NULL,
    installation    TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    executor_id     TEXT NOT NULL,
    live_secrets    TEXT NOT NULL DEFAULT '{}',
    live_generation INTEGER NOT NULL DEFAULT 0,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (deployment, installation),
    FOREIGN KEY (target_id, executor_id) REFERENCES executors (target_id, id)
);

-- A supplied password is a third declaration source. The source column carries
-- a column-level CHECK, which SQLite can only widen by swapping the column;
-- nothing else in the schema names it, so the swap keeps every row and grant.
ALTER TABLE secret_declarations ADD COLUMN source_next TEXT NOT NULL DEFAULT 'generated'
    CHECK (source_next IN ('generated', 'import', 'supplied'));
UPDATE secret_declarations SET source_next = source;
ALTER TABLE secret_declarations DROP COLUMN source;
ALTER TABLE secret_declarations RENAME COLUMN source_next TO source;
