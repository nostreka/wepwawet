-- Singleton selected fleet SSH policy. policy_json is canonical, value-free
-- client connection data from the infrastructure repository; no key or certificate material is
-- stored centrally.
CREATE TABLE ssh_policy_catalog (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    revision        INTEGER NOT NULL,
    content_digest  TEXT    NOT NULL,
    source_revision TEXT    NOT NULL,
    applied_at      TEXT    NOT NULL,
    policy_json     TEXT    NOT NULL
);
