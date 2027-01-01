-- A check requester is one attached deployment allowed to ask for one mode of
-- one infrastructure operation. As for a fleet reader, the row holds no
-- credential: the bearer is verified against the named secret's current
-- authority generation.
CREATE TABLE check_requesters (
    deployment_id INTEGER NOT NULL REFERENCES deployments (id),
    operation     TEXT NOT NULL,
    mode          TEXT NOT NULL,
    secret_id     TEXT NOT NULL,
    granted_at    TEXT NOT NULL,
    PRIMARY KEY (deployment_id, operation, mode)
);

-- NULL is an owner's own review in the cockpit.
ALTER TABLE infra_reviews ADD COLUMN requester_id INTEGER REFERENCES deployments (id);
