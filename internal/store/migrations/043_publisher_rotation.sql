-- One product repository's rotation of the OneDev package publisher Wepwawet
-- already issued it. The retrievable value stays in the authority; this row
-- keeps only the identity the rotation moves from, the identity it mints and
-- how far the handoff got.
--
-- The row is written before anything is minted, so a retry finishes the
-- rotation already in flight instead of issuing a second publisher. Both
-- identities exist at once during the handoff and OneDev token names are unique
-- per owner, so sequence is the ordinal of the publishing identity a rotation
-- issues: the publisher a binding provisions is identity 1 and carries no
-- suffix, so the first rotation issues identity 2.
--
-- token_id records the minted identity before its value reaches the authority,
-- which is what lets a resumed rotation tell the identity it owns from wreckage
-- left by a kill: a token of that name which no rotation records has never been
-- stored or materialized anywhere, so it is removed rather than handed over.
-- issued_at records that the minted identity is proven, stored and now the
-- repository's publisher; revoked_at that the prior token is gone.
CREATE TABLE publisher_rotations (
    id                TEXT    PRIMARY KEY,
    repository_id     INTEGER NOT NULL REFERENCES repositories(id),
    sequence          INTEGER NOT NULL,
    prior_token_id    INTEGER NOT NULL,
    prior_token_name  TEXT    NOT NULL,
    prior_version     INTEGER NOT NULL,
    token_id          INTEGER,
    authority_version INTEGER,
    started_at        TEXT    NOT NULL,
    issued_at         TEXT,
    revoked_at        TEXT,
    UNIQUE (repository_id, sequence)
);

-- A repository runs one rotation at a time: an unfinished handoff is resumed
-- rather than joined by a second one that would mint a third identity.
CREATE UNIQUE INDEX publisher_rotation_in_flight
    ON publisher_rotations (repository_id) WHERE revoked_at IS NULL;
