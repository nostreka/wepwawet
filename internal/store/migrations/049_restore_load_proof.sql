-- A restore reserves the ordinal it will load into before it is authorized and
-- queued, so a reserved ordinal never proved that a dump was loaded. The rename
-- says that plainly, and the new column carries the proof: the generation that
-- one exactly matching, successfully completed `database.restore` operation
-- reported loading. Only that proof makes a generation switchable.
ALTER TABLE consumer_databases RENAME COLUMN restored_generation TO reserved_generation;

-- Existing rows start unproved. No record of an earlier load survives this
-- upgrade, and a reservation is not evidence of one: a restore that is still
-- waiting for its switch is run again rather than switched to on the strength
-- of its reserved ordinal.
ALTER TABLE consumer_databases ADD COLUMN loaded_generation INTEGER NOT NULL DEFAULT 0;

-- The operation that currently owns the reservation. Queueing a restore binds
-- it here, so only that operation's terminal succeeded result may prove the
-- load: once a newer restore takes the reservation over, a redelivered older
-- success describes a generation that has since been reloaded and proves
-- nothing.
ALTER TABLE consumer_databases ADD COLUMN restore_operation TEXT NOT NULL DEFAULT '';
