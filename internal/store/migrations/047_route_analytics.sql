CREATE TABLE route_analytics (
    deployment TEXT NOT NULL,
    unit TEXT NOT NULL,
    route TEXT NOT NULL,
    service TEXT NOT NULL,
    website_id TEXT NOT NULL,
    canonical_host TEXT NOT NULL,
    desired INTEGER NOT NULL,
    purging INTEGER NOT NULL DEFAULT 0,
    reconciliation TEXT NOT NULL DEFAULT 'pending',
    problem_code TEXT NOT NULL DEFAULT '',
    problem_detail TEXT NOT NULL DEFAULT '',
    attempted_at TEXT NOT NULL DEFAULT '',
    reconciled_at TEXT NOT NULL DEFAULT '',
    reconciling_until INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (deployment, unit, route),
    UNIQUE (website_id)
);

CREATE INDEX route_analytics_desired ON route_analytics(desired, deployment, unit, route);
