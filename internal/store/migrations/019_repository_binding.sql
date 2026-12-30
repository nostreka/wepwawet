-- Refuse a binding whose deployment identity is not the one the contract
-- derives from the repository's own project path. Two exact pilot records have
-- a coordinated exit instead of being grandfathered:
--
-- - Homepage project 10 survives as an unattached product repository after its
--   old stateless deployment has no non-purged units. Purged unit audit rows may
--   remain. Its cached path remains unchanged;
--   ordinary repository metadata refresh records the coordinated OneDev rename
--   to nostreka/homepage after the upgrade. A new direct deployment child is
--   then attached through the ordinary workflow.
-- - the deleted proof project 5 has no non-purged units and its stale binding is
--   dropped.
--
-- Both exceptions still fail this migration if a non-purged unit remains. Every
-- other nonconforming binding fails rather than acquiring a guessed identity.
CREATE TABLE binding_conformance (
    deployment   TEXT NOT NULL,
    project_path TEXT NOT NULL,
    derived      TEXT NOT NULL,
    CONSTRAINT nonconforming_binding_needs_an_explicit_coordinated_migration
        CHECK (derived = deployment)
);

INSERT INTO binding_conformance (deployment, project_path, derived)
SELECT d.name, r.project_path,
       COALESCE(CASE WHEN r.project_path LIKE '%/deployment'
                      AND length(r.project_path) - length(replace(r.project_path, '/', '')) = 2
                     THEN replace(substr(r.project_path, 1,
                                         length(r.project_path) - length('/deployment')), '/', '-')
                END, '')
FROM repositories r JOIN deployments d ON d.id = r.deployment_id
WHERE NOT (
    r.forge = 'onedev'
    AND r.project_id = 10
    AND r.project_path = 'nostreka/homepage-deployment'
    AND d.name = 'homepage'
    AND NOT EXISTS (
        SELECT 1 FROM units u WHERE u.deployment_id = d.id AND u.purged_at IS NULL
    )
)
AND NOT (
    r.forge = 'onedev'
    AND r.project_id = 5
    AND r.project_path = 'nostreka/wepwawet-proof-deployment'
    AND d.name = 'wepwawet-proof'
    AND NOT EXISTS (
        SELECT 1 FROM units u WHERE u.deployment_id = d.id AND u.purged_at IS NULL
    )
);

DROP TABLE binding_conformance;

-- A repository is bound on its own and a deployment is an optional attachment
-- to one bound repository, so deployment_id is now absent until the deployment
-- child is attached. The stable identity is the forge plus its project id; the
-- path and the default branch are refreshed metadata, so a rename does not
-- create another repository.
--
-- token_authority keeps whatever each row already records. It is where the
-- retrievable value actually lives, and a schema migration cannot move OpenBao
-- material; new bindings address the token by repository identity.
CREATE TABLE repositories_bound (
    id               INTEGER PRIMARY KEY,
    deployment_id    INTEGER UNIQUE REFERENCES deployments(id),
    forge            TEXT    NOT NULL,
    project_path     TEXT    NOT NULL UNIQUE,
    project_id       INTEGER NOT NULL,
    default_branch   TEXT    NOT NULL,
    token_id         TEXT    NOT NULL UNIQUE,
    token_verifier   TEXT    NOT NULL,
    token_authority  TEXT    NOT NULL,
    token_issued_at  TEXT    NOT NULL,
    created_at       TEXT    NOT NULL,
    UNIQUE (forge, project_id)
);

INSERT INTO repositories_bound
SELECT r.id,
       CASE WHEN r.forge = 'onedev'
                   AND r.project_id = 10
                   AND r.project_path = 'nostreka/homepage-deployment'
                   AND d.name = 'homepage'
                   AND NOT EXISTS (
                       SELECT 1 FROM units u
                       WHERE u.deployment_id = d.id AND u.purged_at IS NULL
                   )
              THEN NULL ELSE r.deployment_id END,
       r.forge, r.project_path, r.project_id, r.default_branch, r.token_id, r.token_verifier,
       r.token_authority, r.token_issued_at, r.created_at
FROM repositories r JOIN deployments d ON d.id = r.deployment_id
WHERE NOT (
    r.forge = 'onedev'
    AND r.project_id = 5
    AND r.project_path = 'nostreka/wepwawet-proof-deployment'
    AND d.name = 'wepwawet-proof'
    AND NOT EXISTS (
        SELECT 1 FROM units u WHERE u.deployment_id = d.id AND u.purged_at IS NULL
    )
);

DROP TABLE repositories;
ALTER TABLE repositories_bound RENAME TO repositories;
