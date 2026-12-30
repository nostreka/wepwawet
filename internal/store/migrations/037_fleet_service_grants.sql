ALTER TABLE targets ADD COLUMN m2m_port_min INTEGER NOT NULL DEFAULT 0;
ALTER TABLE targets ADD COLUMN m2m_port_max INTEGER NOT NULL DEFAULT 0;

ALTER TABLE service_workload_grants RENAME TO service_workload_grants_before_fleet;

CREATE TABLE service_workload_grants (
    grant_id                TEXT PRIMARY KEY,
    producer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    producer_secret_id      TEXT NOT NULL,
    consumer_deployment_id  INTEGER NOT NULL REFERENCES deployments(id),
    consumer_unit           TEXT NOT NULL,
    consumer_service        TEXT NOT NULL,
    consumer_alias          TEXT NOT NULL,
    protocol                TEXT NOT NULL CHECK (protocol IN ('http', 'h2c', 'tcp')),
    locality                TEXT NOT NULL CHECK (locality IN ('target', 'fleet')),
    capabilities            TEXT NOT NULL DEFAULT '',
    provider_unit           TEXT NOT NULL,
    provider_target         TEXT NOT NULL,
    consumer_target         TEXT NOT NULL,
    listener_target         TEXT NOT NULL DEFAULT '',
    listener_port           INTEGER NOT NULL DEFAULT 0,
    desired_present         INTEGER NOT NULL CHECK (desired_present IN (0, 1)),
    ingress_generation      INTEGER NOT NULL DEFAULT 0,
    egress_generation       INTEGER NOT NULL DEFAULT 0,
    ingress_applied_generation INTEGER NOT NULL DEFAULT 0,
    egress_applied_generation  INTEGER NOT NULL DEFAULT 0,
    ingress_health          TEXT NOT NULL DEFAULT '',
    egress_health           TEXT NOT NULL DEFAULT '',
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
FROM service_workload_grants_before_fleet;

DROP TABLE service_workload_grants_before_fleet;

CREATE UNIQUE INDEX service_workload_grants_active_tuple
    ON service_workload_grants (
        producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias
    ) WHERE desired_present = 1;

CREATE INDEX service_workload_grants_by_producer
    ON service_workload_grants (producer_deployment_id, producer_secret_id, desired_present);

CREATE INDEX service_workload_grants_by_consumer
    ON service_workload_grants (consumer_deployment_id, consumer_unit, desired_present);

CREATE TABLE service_grant_runs (
    id                  TEXT PRIMARY KEY,
    consumer_deployment TEXT NOT NULL,
    consumer_unit       TEXT NOT NULL,
    desired_sha         TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('activating', 'succeeded', 'failed')),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE UNIQUE INDEX service_grant_runs_open
    ON service_grant_runs (consumer_deployment, consumer_unit)
    WHERE status = 'activating';

CREATE TABLE service_grant_run_participants (
    run_id       TEXT NOT NULL REFERENCES service_grant_runs(id),
    position     INTEGER NOT NULL,
    deployment   TEXT NOT NULL,
    unit         TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('provider', 'consumer')),
    status       TEXT NOT NULL CHECK (status IN ('pending', 'queued', 'succeeded', 'failed')),
    operation_id TEXT,
    payload      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (run_id, position),
    UNIQUE (run_id, deployment, unit)
);

CREATE INDEX service_grant_run_participants_by_operation
    ON service_grant_run_participants (operation_id);

CREATE TABLE service_grant_run_grants (
    run_id   TEXT NOT NULL REFERENCES service_grant_runs(id),
    grant_id TEXT NOT NULL REFERENCES service_workload_grants(grant_id),
    PRIMARY KEY (run_id, grant_id)
);
