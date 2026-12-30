-- HTTP/h2c export authorization is value-free revision state. The legacy
-- export_protected column remains physically present for SQLite upgrade
-- compatibility but is no longer part of the contract or acceptance logic.
ALTER TABLE secret_declarations ADD COLUMN protocol TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN export_capabilities TEXT NOT NULL DEFAULT '';

-- One opaque identity per active consumer workload binding. Retired rows are
-- retained as lifecycle history and deliberately do not block a later tuple
-- from receiving a fresh id.
CREATE TABLE service_workload_grants (
    grant_id                TEXT PRIMARY KEY,
    producer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    producer_secret_id      TEXT NOT NULL,
    consumer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    consumer_unit           TEXT NOT NULL,
    consumer_service        TEXT NOT NULL,
    consumer_alias          TEXT NOT NULL,
    protocol                TEXT NOT NULL CHECK (protocol IN ('http', 'h2c')),
    locality                TEXT NOT NULL CHECK (locality = 'target'),
    capabilities            TEXT NOT NULL DEFAULT '',
    provider_unit           TEXT NOT NULL,
    provider_target         TEXT NOT NULL,
    consumer_target         TEXT NOT NULL,
    desired_present         INTEGER NOT NULL CHECK (desired_present IN (0, 1)),
    ingress_generation      INTEGER NOT NULL DEFAULT 0,
    egress_generation       INTEGER NOT NULL DEFAULT 0,
    client_serial           TEXT NOT NULL DEFAULT '',
    client_expires_at       TEXT NOT NULL DEFAULT '',
    server_serial           TEXT NOT NULL DEFAULT '',
    server_expires_at       TEXT NOT NULL DEFAULT '',
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    retired_at              TEXT
);

CREATE UNIQUE INDEX service_workload_grants_active_tuple
    ON service_workload_grants (
        producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias
    ) WHERE desired_present = 1;

CREATE INDEX service_workload_grants_by_producer
    ON service_workload_grants (producer_deployment_id, producer_secret_id, desired_present);

CREATE INDEX service_workload_grants_by_consumer
    ON service_workload_grants (consumer_deployment_id, consumer_unit, desired_present);
