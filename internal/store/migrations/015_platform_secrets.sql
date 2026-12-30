-- Platform-owned secrets are not deployment resources. The logical identity is
-- global/<secret_id>; authority_version is the OpenBao generation. Per-target
-- live_version is the generation materialized into Docker auth storage.
CREATE TABLE platform_secrets (
    secret_id         TEXT    PRIMARY KEY,
    authority_version INTEGER NOT NULL,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL
);

CREATE TABLE platform_secret_targets (
    target_id    TEXT    NOT NULL REFERENCES targets(id),
    secret_id    TEXT    NOT NULL REFERENCES platform_secrets(secret_id),
    live_version INTEGER,
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (target_id, secret_id)
);
