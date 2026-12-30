-- Owner browser authentication for the operator cockpit. It is independent of
-- repository tokens, target mTLS and ZITADEL: one owner identity holds several
-- passkeys, and every browser session is server-side and revocable.
CREATE TABLE owner_identity (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    handle     TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- One registered passkey. The credential record is public key material and
-- counters only; nothing here authenticates on its own.
CREATE TABLE owner_passkeys (
    credential_id TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    credential    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_used_at  TEXT NOT NULL DEFAULT ''
);

-- One in-flight registration or login ceremony. The identifier is the digest
-- of the value the browser holds, so the row is unusable without that cookie,
-- and the purpose keeps a registration challenge from finishing a login.
CREATE TABLE owner_challenges (
    id         TEXT PRIMARY KEY,
    purpose    TEXT NOT NULL,
    session    TEXT NOT NULL,
    grant_id   TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL
);

-- One browser session. The cookie carries a bearer token; only its digest is
-- stored. The CSRF token is not a credential on its own and is readable so a
-- page can carry it.
--
-- A session exists only while the passkey that authenticated it does. The
-- reference is what makes revocation structural: removing a passkey, and
-- recovery emptying the whole set, takes every session with it, and no session
-- can be inserted for a credential that is already gone.
CREATE TABLE owner_sessions (
    token_sha256  TEXT PRIMARY KEY,
    csrf_token    TEXT NOT NULL,
    credential_id TEXT NOT NULL REFERENCES owner_passkeys(credential_id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL
);

-- A local root-authorized, single-use, expiring grant to register one passkey.
-- It is the only way to register the first one; there is no first-visitor path.
CREATE TABLE owner_enrollment_grants (
    id           TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    label        TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    consumed_at  TEXT NOT NULL DEFAULT ''
);
