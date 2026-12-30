-- PostgreSQL issuer adapter catalog. Dynamic issuer capabilities are owned
-- resources identified by type=database_credentials; lease timings travel with
-- the declaration so a replacement can be authorised without the document.
-- secret_leases is the per-binding generation channel: bumping generation is
-- what forces the consumer to rematerialise.
ALTER TABLE secret_declarations ADD COLUMN issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN lease_ttl TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN lease_max_ttl TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_declarations ADD COLUMN before_expiry TEXT NOT NULL DEFAULT '';

CREATE TABLE secret_leases (
    consumer_deployment TEXT    NOT NULL,
    consumer_unit       TEXT    NOT NULL,
    consumer_alias      TEXT    NOT NULL,
    service             TEXT    NOT NULL,
    generation          INTEGER NOT NULL,
    granted_at          TEXT    NOT NULL DEFAULT '',
    max_ttl             TEXT    NOT NULL,
    before_expiry       TEXT    NOT NULL,
    payload             TEXT    NOT NULL DEFAULT '',
    state               TEXT    NOT NULL CHECK (state IN ('active', 'revoked')),
    created_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL,
    PRIMARY KEY (consumer_deployment, consumer_unit, consumer_alias, service)
);
