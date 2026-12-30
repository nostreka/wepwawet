package target

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
)

// The two database export modes of the one PostgreSQL adapter. A dynamic
// export issues one lease per binding; an issued export materializes one
// durable login owner per consumer unit.
const (
	DatabaseModeDynamic = "dynamic"
	DatabaseModeIssued  = "issued"
)

// Bootstrap origins, reported by an activation so an operator can tell an
// empty first generation from a reattachment.
const (
	// OriginCreated means the activation created the database itself.
	OriginCreated = "created"
	// OriginReused means it found a database already owned by the expected
	// owner role and attached to it.
	OriginReused = "reused"
)

// DatabaseIdentity is the canonical key of one consumer's logical database:
// its own deployment, unit and local alias, and nothing of the provider. The
// database therefore survives a provider unit rename, provider redeployment,
// platform adoption and every credential reissuance, and both sibling exports
// resolve to the same identity.
func DatabaseIdentity(consumerDeployment, consumerUnit, consumerAlias string) string {
	return strings.Join([]string{consumerDeployment, consumerUnit, consumerAlias}, "\x1f")
}

// DatabaseIdentityUnit reports the consumer unit one database identity belongs
// to.
func DatabaseIdentityUnit(identity string) (deployment, unit, alias string, ok bool) {
	parts := strings.Split(identity, "\x1f")
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

func databaseHash(kind, identity string, bytes int) string {
	sum := sha256.Sum256([]byte("wepwawet.database." + kind + "|" + identity))
	return hex.EncodeToString(sum[:bytes])
}

// DatabaseName is the current generation's database. The identity is stable
// and the ordinal is explicit, so an operator reading a name can always tell
// which generation a consumer is on.
func DatabaseName(identity string, generation int) string {
	return "d" + databaseHash("name", identity, 12) + "_g" + strconv.Itoa(generation)
}

// DatabaseOwnerRole is the durable role that owns the database and its public
// schema across every generation and every credential. Under the dynamic
// export it is `NOLOGIN` and each lease assumes it; under the issued export it
// is itself the login identity.
func DatabaseOwnerRole(identity string) string {
	return "o" + databaseHash("owner", identity, 12)
}

// DatabaseManagementRole is the credential OpenBao owns for one generation.
// It is per generation rather than per identity because each generation has
// its own OpenBao connection, and rotating one connection's root credential
// must not invalidate another's.
func DatabaseManagementRole(identity string, generation int) string {
	return "m" + databaseHash("mgmt", identity, 12) + "_g" + strconv.Itoa(generation)
}

// DatabaseConnectionName is the OpenBao database connection of one generation.
func DatabaseConnectionName(identity string, generation int) string {
	return "wepd-" + databaseHash("connection", identity, 8) + "-g" + strconv.Itoa(generation)
}

// DatabaseLeaseRole is the OpenBao dynamic role of one binding under the
// dynamic export.
func DatabaseLeaseRole(identity, service string) string {
	return "w-" + databaseHash("lease", identity+"\x1f"+service, 8)
}

// DatabaseStaticRole is the OpenBao static role of one consumer unit's durable
// owner login under the issued export. There is one per alias, shared by every
// binding of it.
func DatabaseStaticRole(identity string) string {
	return "ws-" + databaseHash("static", identity, 8)
}

// DatabaseStagingVolume is the Wepwawet-owned volume one database backup
// declaration stages its dump in. It is neither a manifest volume nor the
// product of a consistency job, and its name never reaches a request: the
// broker resolves it by ownership labels.
func DatabaseStagingVolume(deployment, unit, backup string) string {
	return "wepstage-" + databaseHash("staging", DatabaseIdentity(deployment, unit, backup), 8)
}

// managementRoleSQL creates or re-passwords the generation's management role.
// It carries CREATEROLE so OpenBao can create and drop lease users, and its
// plaintext exists only for the handoff into OpenBao.
func managementRoleSQL(role, password string) string {
	return `DO $wep$
BEGIN
  CREATE ROLE ` + role + ` LOGIN PASSWORD '` + password + `' CREATEROLE;
EXCEPTION WHEN duplicate_object THEN
  ALTER ROLE ` + role + ` WITH LOGIN PASSWORD '` + password + `' CREATEROLE;
END
$wep$;`
}

// ownerRoleSQL creates the durable owner role in the shape the export mode
// needs and hands administration of it to the generation's management role.
// Switching modes runs the same statement, which is what converts an existing
// owner role: moving to the dynamic export drops `LOGIN` and clears the
// password, so the issued export's known credential stops working the moment
// the new mode activates.
func ownerRoleSQL(owner, management, mode string) string {
	shape := "NOLOGIN"
	if mode == DatabaseModeIssued {
		shape = "LOGIN"
	}
	convert := "ALTER ROLE " + owner + " WITH NOLOGIN PASSWORD NULL;"
	if mode == DatabaseModeIssued {
		// The password itself is never set here: OpenBao's static role owns it
		// and sets it on registration.
		convert = "ALTER ROLE " + owner + " WITH LOGIN;"
	}
	return `DO $wep$
BEGIN
  CREATE ROLE ` + owner + ` ` + shape + `;
EXCEPTION WHEN duplicate_object THEN NULL;
END
$wep$;
` + convert + `
GRANT ` + owner + ` TO ` + management + ` WITH ADMIN OPTION;`
}

// revokeOwnerLoginSQL invalidates an issued credential: `LOGIN` is withdrawn
// and the known password is rotated away in the same statement, while the role
// and everything it owns stay until the consumer unit's purge.
func revokeOwnerLoginSQL(owner string) string {
	return `ALTER ROLE ` + owner + ` WITH NOLOGIN PASSWORD NULL;`
}

func createDatabaseSQL(database, owner string) string {
	return `CREATE DATABASE ` + database + ` OWNER ` + owner + `;`
}

// databaseConnectSQL makes connectivity explicit instead of inherited. A new
// database grants `CONNECT` and `TEMPORARY` to `PUBLIC` by default, so every
// role in the cluster can reach it; withdrawing that and naming the identities
// that may connect is what keeps a consumer's database reachable only by its
// own credentials. Under the issued export the owner role is the login
// identity, so it is named here rather than relying on being the owner.
func databaseConnectSQL(database, owner string) string {
	quoted := `"` + database + `"`
	return `REVOKE ALL ON DATABASE ` + quoted + ` FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE ` + quoted + ` TO ` + owner + `;`
}

// databaseOwnerQuery asks the live cluster who owns a database, and answers the
// empty string when it does not exist. Bootstrap is reconciled against this
// rather than against the target journal, so a lost journal, a rebuilt provider
// and a re-declared alias are all covered by one rule.
func databaseOwnerQuery(database string) string {
	return `SELECT COALESCE((SELECT pg_catalog.pg_get_userbyid(datdba)
        FROM pg_catalog.pg_database WHERE datname = '` + database + `'), '');`
}

// consumerDatabaseQuery lists the databases of one owner role that still exist
// on this cluster. The provider retirement preflight uses it to check the live
// cluster independently of any journal.
const consumerDatabaseQuery = `SELECT d.datname FROM pg_catalog.pg_database d
    JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
    WHERE r.rolname LIKE 'o%' ORDER BY d.datname;`

// extensionSQL installs the requested extensions as the administrator. Every
// name is checked against the compiled allowlist first: a manifest value never
// reaches an interpolated statement on the strength of upstream validation
// alone.
func extensionSQL(extensions []string) (string, error) {
	var b strings.Builder
	for _, extension := range sortedExtensions(extensions) {
		if !contract.VettedExtension(extension) {
			return "", fmt.Errorf("extension %q is not vetted", extension)
		}
		fmt.Fprintf(&b, "CREATE EXTENSION IF NOT EXISTS %s;\n", extension)
	}
	return b.String(), nil
}

func schemaOwnerSQL(owner string) string {
	return "ALTER SCHEMA public OWNER TO " + owner + ";"
}

// leaseStatements are the creation and revocation statements of one dynamic
// lease user. The lease holds the owner role with `SET` allowed and inheritance
// off and defaults to it on login, so an ordinary session creates every object
// as the durable owner while a session that executes `SET ROLE NONE` falls back
// to a user holding no privileges of its own. No lease user is a superuser or
// holds CREATEDB or CREATEROLE, and its connectivity is granted exactly rather
// than inherited from `PUBLIC`.
//
// Revocation is ordered by what PostgreSQL requires: a role cannot be dropped
// while any object still depends on it, and a privilege granted to it — down to
// the `CONNECT` this very statement set gave it — is such a dependency. Creating
// the role also makes the management user a member of it, and that membership
// blocks `DROP ROLE` the same way. So anything the lease somehow came to own is
// first reassigned to the durable owner rather than destroyed, then every
// remaining privilege of the lease is dropped, then the creator membership is
// revoked, and only then is the role itself removed. Dropping the role first
// would fail, and the authority would keep re-offering a login that still works.
func leaseStatements(database, owner string) (creation, revocation []string) {
	quoted := `"` + database + `"`
	creation = []string{
		`CREATE ROLE "{{name}}" WITH LOGIN NOINHERIT PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`,
		`GRANT CONNECT, TEMPORARY ON DATABASE ` + quoted + ` TO "{{name}}";`,
		`GRANT ` + owner + ` TO "{{name}}";`,
		`ALTER ROLE "{{name}}" SET ROLE ` + owner + `;`,
	}
	// PostgreSQL gives the creator ADMIN but no inherited privileges. OpenBao
	// executes the full revocation in one transaction, so this membership is
	// gone at commit and rolls back with any failure. SET stays disabled.
	//
	// The role can already be gone: OpenBao may commit this transaction and then
	// fail to record that the lease ended. Its retry must succeed, so the
	// statements run only while the role exists. OpenBao passes a statement
	// containing END to PostgreSQL whole.
	revocation = []string{strings.Join([]string{
		`DO $wep_revoke$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = '{{name}}') THEN`,
		`GRANT "{{name}}" TO CURRENT_USER WITH INHERIT TRUE, SET FALSE;`,
		`REASSIGN OWNED BY "{{name}}" TO ` + owner + `;`,
		`DROP OWNED BY "{{name}}";`,
		`REVOKE ` + owner + ` FROM "{{name}}";`,
		`REVOKE "{{name}}" FROM CURRENT_USER;`,
		`DROP ROLE "{{name}}";`,
		`END IF; END $wep_revoke$;`,
	}, "\n")}
	return creation, revocation
}

// restoreCreatorMembershipSQL returns the management role to PostgreSQL's
// normal post-CREATE ROLE relationship with every surviving lease login of
// this owner. Legacy revocation recovery temporarily clears these memberships
// so an old lease can be dropped; current leases still need ADMIN OPTION for
// OpenBao to extend their VALID UNTIL timestamp.
func restoreCreatorMembershipSQL(owner, management string) string {
	return `DO $wep_restore$ DECLARE r record; BEGIN
FOR r IN SELECT m.rolname AS member FROM pg_auth_members am
JOIN pg_roles o ON o.oid = am.roleid JOIN pg_roles m ON m.oid = am.member
WHERE o.rolname = ` + pgLiteral(owner) + ` AND m.rolcanlogin AND m.rolname <> ` + pgLiteral(management) + ` LOOP
BEGIN EXECUTE format('GRANT %I TO %I WITH ADMIN TRUE, SET FALSE, INHERIT FALSE', r.member, ` + pgLiteral(management) + `); EXCEPTION WHEN undefined_object THEN NULL; END;
END LOOP; END $wep_restore$;`
}

// dropDatabaseSQL removes one generation and everything in it. Only a consumer
// unit's own purge, or the confirmed purge of a superseded generation, ever
// reaches this.
func dropDatabaseSQL(database string) string {
	return `DROP DATABASE IF EXISTS ` + database + ` WITH (FORCE);`
}

func dropRoleSQL(role string) string {
	return `DROP ROLE IF EXISTS ` + role + `;`
}

func sortedExtensions(extensions []string) []string {
	unique := append([]string(nil), extensions...)
	sort.Strings(unique)
	return slices.Compact(unique)
}
