-- An apply requester is one attached deployment allowed to ask for one change:
-- one operation at one exact catalog revision on one host. It is kept apart
-- from check_requesters, so no check grant can ever cover a change.
CREATE TABLE apply_requesters (
    deployment_id INTEGER NOT NULL REFERENCES deployments (id),
    operation     TEXT NOT NULL,
    revision      TEXT NOT NULL,
    host_input    TEXT NOT NULL,
    host          TEXT NOT NULL,
    secret_id     TEXT NOT NULL,
    granted_at    TEXT NOT NULL,
    PRIMARY KEY (deployment_id, operation)
);
