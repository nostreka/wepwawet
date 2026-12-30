-- Destroying the material of a removed secret is an external call, so it runs
-- with no transaction open and the store's single connection free. A row here
-- names one exact authority instance that call is destroying, and outlives both
-- the destroying request's transaction and the process running it.
--
-- The reservation is what keeps a concurrent revision from declaring the same
-- secret again across that window: without it, a reactivation accepted while
-- destruction runs commits a declaration whose material is about to disappear.
-- The removal's own commit clears the reservation; a failed or interrupted
-- destruction keeps it, so the exact instance is still named for the forward
-- retry that completes the removal.
CREATE TABLE secret_destruction_reservations (
    deployment_id INTEGER NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    secret_id     TEXT NOT NULL,
    unit          TEXT NOT NULL,
    scope         TEXT NOT NULL,
    reserved_at   TEXT NOT NULL,
    PRIMARY KEY (deployment_id, secret_id, unit)
);
