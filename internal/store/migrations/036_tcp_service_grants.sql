-- TCP uses the same durable workload identity and lifecycle as HTTP/h2c, but
-- carries no application metadata or capability set.
ALTER TABLE service_workload_grants RENAME TO service_workload_grants_before_tcp;

CREATE TABLE service_workload_grants (
    grant_id                TEXT PRIMARY KEY,
    producer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    producer_secret_id      TEXT NOT NULL,
    consumer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    consumer_unit           TEXT NOT NULL,
    consumer_service        TEXT NOT NULL,
    consumer_alias          TEXT NOT NULL,
    protocol                TEXT NOT NULL CHECK (protocol IN ('http', 'h2c', 'tcp')),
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

INSERT INTO service_workload_grants (
    grant_id, producer_deployment_id, producer_secret_id,
    consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
    protocol, locality, capabilities, provider_unit, provider_target,
    consumer_target, desired_present, ingress_generation, egress_generation,
    client_serial, client_expires_at, server_serial, server_expires_at,
    created_at, updated_at, retired_at
)
SELECT
    grant_id, producer_deployment_id, producer_secret_id,
    consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
    protocol, locality, capabilities, provider_unit, provider_target,
    consumer_target, desired_present, ingress_generation, egress_generation,
    client_serial, client_expires_at, server_serial, server_expires_at,
    created_at, updated_at, retired_at
FROM service_workload_grants_before_tcp;

DROP TABLE service_workload_grants_before_tcp;

CREATE UNIQUE INDEX service_workload_grants_active_tuple
    ON service_workload_grants (
        producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias
    ) WHERE desired_present = 1;

CREATE INDEX service_workload_grants_by_producer
    ON service_workload_grants (producer_deployment_id, producer_secret_id, desired_present);

CREATE INDEX service_workload_grants_by_consumer
    ON service_workload_grants (consumer_deployment_id, consumer_unit, desired_present);
