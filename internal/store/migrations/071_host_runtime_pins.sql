CREATE TABLE host_runtime_pins (
    pin_key     TEXT PRIMARY KEY,
    artifact_id INTEGER NOT NULL REFERENCES generic_artifacts(id) ON DELETE RESTRICT
);

CREATE INDEX host_runtime_pins_artifact ON host_runtime_pins (artifact_id);
