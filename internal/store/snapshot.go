package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ArtifactFormat is the on-disk contract of a Wepwawet SQLite snapshot.
// Later automation reads this string first and refuses a format it does not know.
const ArtifactFormat = "wepwawet-sqlite/1"

// OpenBaoArtifactFormat is the on-disk contract of an OpenBao Raft snapshot
// artifact. The file itself is sealed cluster state: it has no readable schema
// or identities, only integrity metadata.
const OpenBaoArtifactFormat = "openbao-raft/1"

// SnapshotArtifact is the fixed file name the broker archives and retrieves.
const SnapshotArtifact = "wepwawet.sqlite"

// OpenBaoSnapshotArtifact is the fixed file name of a Raft snapshot artifact.
const OpenBaoSnapshotArtifact = "raft.snap"

// IdentityCount is one identity family reduced to a count and a digest over
// its sorted stable identities. It carries no value.
type IdentityCount struct {
	Count  int    `json:"count"`
	Digest string `json:"digest"`
}

// Identities is the value-free summary that decides whether a restored
// database is the same state as the artifact it came from.
type Identities struct {
	Repositories IdentityCount `json:"repositories"`
	Deployments  IdentityCount `json:"deployments"`
	Targets      IdentityCount `json:"targets"`
	Operations   IdentityCount `json:"operations"`
}

// Manifest describes one snapshot artifact. It travels next to the file and
// is the only thing a restore reads before trusting it.
type Manifest struct {
	Format        string `json:"format"`
	Artifact      string `json:"artifact"`
	TakenAt       string `json:"taken_at"`
	SchemaVersion int    `json:"schema_version,omitempty"`
	SizeBytes     int64  `json:"size_bytes"`
	SHA256        string `json:"sha256"`
	// Identities describes a readable database artifact and is nil for an
	// opaque one such as a sealed Raft snapshot.
	Identities *Identities `json:"identities,omitempty"`
}

// ManifestName is the manifest path belonging to an artifact path.
func ManifestName(artifact string) string { return artifact + ".json" }

func openRaw(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)", filepath.Clean(path))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// Snapshot writes a transactionally consistent copy of the database at path to
// artifact. VACUUM INTO reads one snapshot of the committed state through a
// read transaction, so the live server keeps writing and the result is a
// single self-contained file with no WAL sidecar and no host path inside it.
func Snapshot(path, artifact string) error {
	if err := os.MkdirAll(filepath.Dir(artifact), 0o700); err != nil {
		return err
	}
	if err := os.Remove(artifact); err != nil && !os.IsNotExist(err) {
		return err
	}
	db, err := openRaw(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, artifact); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	return os.Chmod(artifact, 0o600)
}

// WriteManifest describes artifact and writes the manifest beside it.
func WriteManifest(artifact string) (Manifest, error) {
	info, err := os.Stat(artifact)
	if err != nil {
		return Manifest{}, err
	}
	sum, err := fileSHA256(artifact)
	if err != nil {
		return Manifest{}, err
	}
	db, err := openRaw(artifact)
	if err != nil {
		return Manifest{}, err
	}
	defer db.Close()
	version, err := schemaVersion(db)
	if err != nil {
		return Manifest{}, err
	}
	identities, err := readIdentities(db)
	if err != nil {
		return Manifest{}, err
	}
	return writeManifest(artifact, Manifest{
		Format:        ArtifactFormat,
		Artifact:      filepath.Base(artifact),
		TakenAt:       info.ModTime().UTC().Format(time.RFC3339),
		SchemaVersion: version,
		SizeBytes:     info.Size(),
		SHA256:        sum,
		Identities:    &identities,
	})
}

// WriteFileManifest describes one opaque artifact - identity, timing, size and
// checksum only. A sealed OpenBao Raft snapshot has no readable schema or
// identities to record.
func WriteFileManifest(artifact, format string) (Manifest, error) {
	info, err := os.Stat(artifact)
	if err != nil {
		return Manifest{}, err
	}
	sum, err := fileSHA256(artifact)
	if err != nil {
		return Manifest{}, err
	}
	return writeManifest(artifact, Manifest{
		Format:    format,
		Artifact:  filepath.Base(artifact),
		TakenAt:   info.ModTime().UTC().Format(time.RFC3339),
		SizeBytes: info.Size(),
		SHA256:    sum,
	})
}

func writeManifest(artifact string, manifest Manifest) (Manifest, error) {
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if err := os.WriteFile(ManifestName(artifact), append(body, '\n'), 0o600); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// ReadManifest loads and checks the manifest belonging to artifact, including
// the artifact's own size and checksum.
func ReadManifest(artifact string) (Manifest, error) {
	body, err := os.ReadFile(ManifestName(artifact))
	if err != nil {
		return Manifest{}, err
	}
	var manifest Manifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return Manifest{}, err
	}
	switch manifest.Format {
	case ArtifactFormat, OpenBaoArtifactFormat:
	default:
		return Manifest{}, fmt.Errorf("artifact format %q is not %s", manifest.Format, ArtifactFormat)
	}
	info, err := os.Stat(artifact)
	if err != nil {
		return Manifest{}, err
	}
	if info.Size() != manifest.SizeBytes {
		return Manifest{}, fmt.Errorf("artifact is %d bytes, manifest records %d",
			info.Size(), manifest.SizeBytes)
	}
	sum, err := fileSHA256(artifact)
	if err != nil {
		return Manifest{}, err
	}
	if sum != manifest.SHA256 {
		return Manifest{}, fmt.Errorf("artifact SHA-256 does not match the manifest")
	}
	return manifest, nil
}

// InstallArtifact copies artifact to dest. It refuses an existing dest so a
// restore can only ever create a disposable database.
func InstallArtifact(artifact, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("%s already exists; restore only ever creates a database", dest)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	in, err := os.Open(artifact)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dest)
		return err
	}
	return out.Close()
}

// Identities reports the value-free identity summary of an open store.
func (s *Store) Identities() (Identities, error) { return readIdentities(s.db) }

// IdentitiesAt reads identities from an existing database without applying
// migrations, so a live backup never mutates the source schema.
func IdentitiesAt(path string) (Identities, error) {
	db, err := openRaw(path)
	if err != nil {
		return Identities{}, err
	}
	defer db.Close()
	return readIdentities(db)
}

// IntegrityCheckAt opens an existing SQLite artifact read-only and requires
// SQLite's full integrity check to return exactly "ok". It never applies
// migrations or creates a sidecar, so it is safe for a bounded restore tree.
func IntegrityCheckAt(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)", filepath.Clean(path))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	rows, err := db.Query(`PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("sqlite integrity check: %w", err)
	}
	defer rows.Close()
	var findings []string
	for rows.Next() {
		var finding string
		if err := rows.Scan(&finding); err != nil {
			return err
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(findings) != 1 || findings[0] != "ok" {
		return errors.New("sqlite integrity check did not return ok")
	}
	return nil
}

// SchemaVersion reports the highest migration applied to an open store.
func (s *Store) SchemaVersion() (int, error) { return schemaVersion(s.db) }

func readIdentities(db *sql.DB) (Identities, error) {
	var identities Identities
	families := []struct {
		into  *IdentityCount
		query string
	}{
		{&identities.Repositories, `SELECT forge || '/' || project_id FROM repositories`},
		{&identities.Deployments, `SELECT name FROM deployments`},
		{&identities.Targets, `SELECT id FROM targets`},
		{&identities.Operations, `SELECT id FROM operations`},
	}
	for _, family := range families {
		count, err := identityDigest(db, family.query)
		if err != nil {
			return Identities{}, err
		}
		*family.into = count
	}
	return identities, nil
}

func identityDigest(db *sql.DB, query string) (IdentityCount, error) {
	rows, err := db.Query(query)
	if err != nil {
		return IdentityCount{}, err
	}
	defer rows.Close()
	var identities []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return IdentityCount{}, err
		}
		identities = append(identities, value)
	}
	if err := rows.Err(); err != nil {
		return IdentityCount{}, err
	}
	sort.Strings(identities)
	digest := sha256.New()
	for _, value := range identities {
		fmt.Fprintf(digest, "%s\n", value)
	}
	return IdentityCount{
		Count:  len(identities),
		Digest: hex.EncodeToString(digest.Sum(nil)),
	}, nil
}

func schemaVersion(db *sql.DB) (int, error) {
	var version sql.NullInt64
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, err
	}
	return int(version.Int64), nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
