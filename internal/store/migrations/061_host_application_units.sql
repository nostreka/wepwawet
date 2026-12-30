-- A unit may run either a Compose graph on the system target or one pinned
-- long-running application on a separately enrolled user executor.
ALTER TABLE units ADD COLUMN runtime TEXT NOT NULL DEFAULT 'compose'
    CHECK (runtime IN ('compose', 'host-application'));
ALTER TABLE units ADD COLUMN executor_id TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_application TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_family TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_version TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_variant TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN host_port INTEGER NOT NULL DEFAULT 0;
ALTER TABLE units ADD COLUMN live_host_version TEXT NOT NULL DEFAULT '';
ALTER TABLE units ADD COLUMN live_host_digest TEXT NOT NULL DEFAULT '';

-- A stable loopback listener remains reserved with the unit through retirement
-- and is released only when the purged declaration is removed.
CREATE UNIQUE INDEX unit_host_listener
    ON units (target, host_port)
    WHERE runtime = 'host-application' AND host_port > 0;

-- Each executor lifecycle operation hands off to exactly one system-target
-- route operation. The link makes retrying a result report idempotent.
CREATE TABLE operation_handoffs (
    source_operation_id TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE,
    target_operation_id TEXT NOT NULL UNIQUE REFERENCES operations(id) ON DELETE CASCADE
);
