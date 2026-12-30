CREATE TABLE target_listeners (
    target_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    deployment TEXT NOT NULL,
    unit TEXT NOT NULL,
    PRIMARY KEY (target_id, protocol, port)
);

CREATE TABLE unit_publications (
    deployment TEXT NOT NULL,
    unit TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    addresses TEXT NOT NULL,
    PRIMARY KEY (deployment, unit, endpoint)
);
