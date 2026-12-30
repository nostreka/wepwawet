-- Shared PostgreSQL as a recoverable target capability.
--
-- The `database-static` export is the issued sibling of the dynamic `database`
-- capability: same adapter, one durable login owner per consumer unit instead
-- of one lease per binding, and an in-place password rotation interval instead
-- of a lease expiry window. It shares secret_declarations and secret_leases
-- with the dynamic export; an issued credential row is the one whose `service`
-- is empty, because it belongs to the consumer unit rather than to one
-- binding, and whose before_expiry is empty because it never expires.
ALTER TABLE secret_declarations ADD COLUMN rotation_interval TEXT NOT NULL DEFAULT '';

-- A consumer's requested extensions travel with its import declaration; the
-- provider adapter installs them through administrative bootstrap.
ALTER TABLE secret_declarations ADD COLUMN extensions TEXT NOT NULL DEFAULT '';

-- Exact backup coverage extends to imported databases. A declaration names
-- exactly one source, so exactly one of the two columns is non-empty, and each
-- source is covered at most once.
ALTER TABLE deployment_backups ADD COLUMN source_database TEXT NOT NULL DEFAULT '';

DROP INDEX deployment_backups_volume;
CREATE UNIQUE INDEX deployment_backups_volume
    ON deployment_backups (deployment_id, source_volume) WHERE source_volume != '';
CREATE UNIQUE INDEX deployment_backups_database
    ON deployment_backups (deployment_id, source_database) WHERE source_database != '';

-- A database source's scheduled run names the imported alias instead of a
-- volume; one of the two is recorded, exactly as in the coverage row.
ALTER TABLE scheduled_backup_runs ADD COLUMN source_database TEXT NOT NULL DEFAULT '';

-- The live generation of each consumer-derived logical database. The identity
-- (deployment, unit, alias) is stable; the ordinal is what a restore advances.
-- restored_generation is a generation that has been loaded and is waiting for
-- the separate confirmed switch, and is zero when none is.
CREATE TABLE consumer_databases (
    consumer_deployment TEXT    NOT NULL,
    consumer_unit       TEXT    NOT NULL,
    consumer_alias      TEXT    NOT NULL,
    generation          INTEGER NOT NULL DEFAULT 1,
    restored_generation INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL,
    PRIMARY KEY (consumer_deployment, consumer_unit, consumer_alias)
);

-- A unit's logical database state is recorded beside its volume state: the two
-- are removed by different mechanisms, so one flag cannot answer for both.
ALTER TABLE units ADD COLUMN databases INTEGER NOT NULL DEFAULT 0;

-- What the activation that prepared the live generation did to it: created it
-- empty, or reused one already owned by the expected owner role. A generation
-- whose ownership could not be proved never reaches this table, because the
-- activation itself is refused.
ALTER TABLE consumer_databases ADD COLUMN origin TEXT NOT NULL DEFAULT '';
