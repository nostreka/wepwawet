-- The subject a step names, read from its immutable payload. History grows
-- without bound and one activation payload reaches 100 KB, so lookups by
-- subject read these indexes and never decode the payloads themselves.
ALTER TABLE steps ADD COLUMN deployment TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.deployment') END) VIRTUAL;
ALTER TABLE steps ADD COLUMN unit TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.unit') END) VIRTUAL;
ALTER TABLE steps ADD COLUMN installation TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.installation') END) VIRTUAL;
ALTER TABLE steps ADD COLUMN backup TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.backup') END) VIRTUAL;
ALTER TABLE steps ADD COLUMN source TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.source') END) VIRTUAL;
ALTER TABLE steps ADD COLUMN desired_sha TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.desired_sha') END) VIRTUAL;

CREATE INDEX steps_by_subject ON steps (deployment, unit, installation, backup, desired_sha, operation_id, step_key);
CREATE INDEX steps_subject_of_operation ON steps (operation_id, deployment, unit, installation, source);

-- Almost all operations are terminal; lane and blocker checks want the few open.
CREATE INDEX operations_status ON operations (status);
