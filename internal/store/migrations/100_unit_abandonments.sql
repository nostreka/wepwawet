-- Value-free record of a retired unit whose machine is gone, so its cleanup was
-- completed centrally. settled_at stays empty until the server has withdrawn
-- the unit's DNS records and database permissions.
CREATE TABLE unit_abandonments (
    deployment         TEXT NOT NULL,
    unit               TEXT NOT NULL,
    target_id          TEXT NOT NULL,
    abandoned_at       TEXT NOT NULL,
    last_seen_at       TEXT,
    routes             TEXT NOT NULL,
    databases          TEXT NOT NULL,
    dropped_operations TEXT NOT NULL,
    settled_at         TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (deployment, unit, abandoned_at)
);
