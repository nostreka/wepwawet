package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/nostreka/wepwawet/internal/hostapp"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Executor kinds this build enrolls. The system executor is the target itself
// and has no row here.
const (
	KindUserLinux = hostapp.KindUserLinux
	KindUserMacOS = hostapp.KindUserMacOS
)

const (
	CapabilityHostApplication   = "host-application"
	CapabilityAgentInstallation = "agent-installation"
	CapabilityUserConfiguration = "user-configuration"
)

// Executor is one separately enrolled execution boundary of a target.
type Executor struct {
	TargetID     string
	ID           string
	Kind         string
	OSSubject    string
	Capabilities []string
	CreatedAt    string
	EnrolledAt   sql.NullString
	CertSerial   sql.NullString
	CertNotAfter sql.NullString
	LastSeenAt   sql.NullString
	OS           string
	OSVersion    string
	Architecture string
	// OneDevAccount is the approved OneDev account, empty when none is.
	OneDevAccount string
}

// Has reports whether the approved set includes name.
func (e Executor) Has(capability string) bool {
	for _, approved := range e.Capabilities {
		if approved == capability {
			return true
		}
	}
	return false
}

// CreateExecutor registers one execution boundary beneath an existing target.
func (s *Store) CreateExecutor(targetID, id, kind, subject string, capabilities []string) error {
	if _, err := s.TargetByID(targetID); err != nil {
		return err
	}
	if kind != KindUserLinux && kind != KindUserMacOS {
		return fmt.Errorf("executor kind %q is not one this build enrolls", kind)
	}
	if subject == "" {
		return errors.New("a user executor needs the OS subject it runs as")
	}
	if len(capabilities) == 0 {
		return errors.New("an executor needs at least one approved capability")
	}
	sorted := append([]string(nil), capabilities...)
	sort.Strings(sorted)
	for _, capability := range sorted {
		if !validExecutorCapability(capability) {
			return fmt.Errorf("capability %q is not one a user executor may hold", capability)
		}
	}
	encoded, err := json.Marshal(sorted)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO executors
        (target_id, id, kind, os_subject, capabilities, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		targetID, id, kind, subject, string(encoded), now())
	if err != nil && isUnique(err) {
		return ErrAlreadyExists
	}
	return err
}

// GrantExecutorCapability adds one approved user-bound capability without
// replacing the executor's enrolled identity. Repeating the grant is a no-op.
// Read and write share one transaction so two concurrent grants of different
// capabilities both survive instead of one overwriting the other.
func (s *Store) GrantExecutorCapability(targetID, executorID, capability string) (bool, error) {
	if !validExecutorCapability(capability) {
		return false, fmt.Errorf("capability %q is not one a user executor may hold", capability)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var raw string
	err = tx.QueryRow(`SELECT capabilities FROM executors WHERE target_id = ? AND id = ?`,
		targetID, executorID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	var capabilities []string
	if err := json.Unmarshal([]byte(raw), &capabilities); err != nil {
		return false, err
	}
	for _, held := range capabilities {
		if held == capability {
			return false, nil
		}
	}
	capabilities = append(capabilities, capability)
	sort.Strings(capabilities)
	encoded, err := json.Marshal(capabilities)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE executors SET capabilities = ? WHERE target_id = ? AND id = ?`,
		string(encoded), targetID, executorID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

var oneDevAccountPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// SetExecutorOneDevAccount approves the OneDev account whose credential this
// executor receives. current must name the account being replaced, so one
// person's executor cannot silently move to another's account. An empty account
// withdraws the approval at any time, also while a credential is on its way.
// Another account has to wait until the executor confirms the current one, so
// a replaced account's token is never delivered afterwards. The controller
// lease keeps the change out of a running issuance.
func (s *Store) SetExecutorOneDevAccount(targetID, executorID, account, current string) (bool, error) {
	if account != "" && !oneDevAccountPattern.MatchString(account) {
		return false, fmt.Errorf("invalid OneDev account %q", account)
	}
	release, err := s.AcquireSubjectBindingController()
	if err != nil {
		return false, err
	}
	defer release()
	executor, err := s.ExecutorByID(targetID, executorID)
	if err != nil {
		return false, err
	}
	binding, err := s.SubjectBinding(targetID, executorID, contract.BindingOneDev)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, err
	}
	unrevoked := err == nil && !binding.RevokedAt.Valid
	// An empty approval beside such a credential means unknown, not absent.
	if unrevoked && binding.Issuer == "" {
		return false, fmt.Errorf("executor %s/%s holds a credential whose issuer is not verified yet; reconcile it first",
			targetID, executorID)
	}
	if executor.OneDevAccount == account {
		return false, nil
	}
	if executor.OneDevAccount != current {
		return false, fmt.Errorf("executor %s/%s has OneDev account %q, not %q",
			targetID, executorID, executor.OneDevAccount, current)
	}
	if account != "" && unrevoked {
		if current == "" {
			return false, fmt.Errorf("executor %s/%s still holds the credential of a withdrawn account; reconcile it first",
				targetID, executorID)
		}
		if binding.Phase != "" || binding.LiveVersion != binding.AuthorityVersion {
			return false, fmt.Errorf("executor %s/%s has not confirmed its current credential; wait for it or withdraw the account",
				targetID, executorID)
		}
	}
	result, err := s.db.Exec(`UPDATE executors SET onedev_account = ?
		WHERE target_id = ? AND id = ? AND onedev_account = ?`, account, targetID, executorID, current)
	if err != nil {
		return false, err
	}
	return true, oneRow(result)
}

func validExecutorCapability(capability string) bool {
	// A user executor can never receive a system capability: it has an OS
	// subject, not the machine's authority.
	return capability == CapabilityHostApplication || capability == CapabilityAgentInstallation ||
		capability == CapabilityUserConfiguration
}

// ExecutorByID returns one enrolled execution boundary.
func (s *Store) ExecutorByID(targetID, id string) (Executor, error) {
	return scanExecutor(s.db.QueryRow(executorSelect+` WHERE target_id = ? AND id = ?`, targetID, id))
}

// ListExecutors returns every executor, or one target's.
func (s *Store) ListExecutors(targetID string) ([]Executor, error) {
	query := executorSelect
	args := []any{}
	if targetID != "" {
		query += ` WHERE target_id = ?`
		args = append(args, targetID)
	}
	rows, err := s.db.Query(query+` ORDER BY target_id, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Executor
	for rows.Next() {
		executor, err := scanExecutor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, executor)
	}
	return out, rows.Err()
}

// SaveExecutorEnrollmentToken stores the verifier of a one-use grant bound to
// the exact target and executor.
func (s *Store) SaveExecutorEnrollmentToken(tokenID, targetID, executorID, verifier string, ttl time.Duration) error {
	if _, err := s.ExecutorByID(targetID, executorID); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO enrollment_tokens
        (id, target_id, executor_id, verifier, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		tokenID, targetID, executorID, verifier, now(),
		time.Now().UTC().Add(ttl).Format(time.RFC3339Nano))
	return err
}

// MarkExecutorEnrolled records the issued certificate metadata after a
// successful sign.
func (s *Store) MarkExecutorEnrolled(targetID, executorID, serial, notAfter string) error {
	_, err := s.db.Exec(`UPDATE executors SET enrolled_at = ?, cert_serial = ?, cert_not_after = ?
        WHERE target_id = ? AND id = ?`, now(), serial, notAfter, targetID, executorID)
	return err
}

// MarkExecutorCert updates serial and expiry after a renewal without resetting
// enrollment.
func (s *Store) MarkExecutorCert(targetID, executorID, serial, notAfter string) error {
	_, err := s.db.Exec(`UPDATE executors SET cert_serial = ?, cert_not_after = ?
        WHERE target_id = ? AND id = ?`, serial, notAfter, targetID, executorID)
	return err
}

// TouchExecutor records an authenticated heartbeat and the executor's own
// value-free facts.
func (s *Store) TouchExecutor(targetID, executorID, osName, osVersion, architecture string) error {
	_, err := s.db.Exec(`UPDATE executors SET last_seen_at = ?, os = ?, os_version = ?, architecture = ?
        WHERE target_id = ? AND id = ?`, now(), osName, osVersion, architecture, targetID, executorID)
	return err
}

const executorSelect = `SELECT target_id, id, kind, os_subject, capabilities, created_at,
        enrolled_at, cert_serial, cert_not_after, last_seen_at, os, os_version, architecture,
        onedev_account FROM executors`

func scanExecutor(row scanner) (Executor, error) {
	var executor Executor
	var raw string
	err := row.Scan(&executor.TargetID, &executor.ID, &executor.Kind, &executor.OSSubject, &raw,
		&executor.CreatedAt, &executor.EnrolledAt, &executor.CertSerial, &executor.CertNotAfter,
		&executor.LastSeenAt, &executor.OS, &executor.OSVersion, &executor.Architecture,
		&executor.OneDevAccount)
	if errors.Is(err, sql.ErrNoRows) {
		return Executor{}, ErrNotFound
	}
	if err != nil {
		return Executor{}, err
	}
	return executor, json.Unmarshal([]byte(raw), &executor.Capabilities)
}
