CREATE TABLE target_routes (
    target_id TEXT NOT NULL,
    host TEXT NOT NULL,
    PRIMARY KEY (target_id, host)
);
CREATE UNIQUE INDEX target_routes_host ON target_routes(host);
INSERT INTO target_routes (target_id, host)
    SELECT id, route_host FROM targets WHERE trim(route_host) != '';
ALTER TABLE targets DROP COLUMN route_host;
