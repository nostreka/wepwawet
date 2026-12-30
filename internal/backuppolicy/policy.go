// Package backuppolicy parses and validates the value-free backup-policy catalog.
package backuppolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MinCatalogRevision is the lowest monotonic catalog revision this build accepts.
const MinCatalogRevision = 1

const (
	// StandardPolicy is the default executable deployment policy. Its identity
	// is deliberately backend-neutral: the applied platform chooses the provider.
	StandardPolicy  = "standard"
	ShortSFTPPolicy = "short-sftp"
	CaptureFrequent = "frequent"
	CaptureDaily    = "daily"

	DestinationMnemosyneSFTP = "mnemosyne-sftp"
	DestinationMnemosyneB2   = "mnemosyne-b2"

	// ShortSFTP retention defaults enforced per-source in Kopia.
	ShortSFTPKeepSixHourly = 28
	ShortSFTPKeepDaily     = 14
	ShortSFTPKeepMonthly   = 0
)

// PolicyDestinations returns the full destination set for manual runs of a
// named policy.
func PolicyDestinations(policy string) []string {
	if policy == ShortSFTPPolicy {
		return []string{DestinationMnemosyneSFTP}
	}
	return []string{DestinationMnemosyneSFTP, DestinationMnemosyneB2}
}

var (
	// ErrConflict reports content that cannot replace the active catalog under
	// the offered revision or source commit rules.
	ErrConflict = errors.New("backup policy catalog content conflicts with the active catalog")
	// ErrDowngrade reports an apply of a lower catalog revision.
	ErrDowngrade = errors.New("backup policy catalog revision is lower than the active revision")

	identRE = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	delayRE = regexp.MustCompile(`^[0-9]+[smhdw]$`)
	// Schedules are systemd calendar fragments: digits, wildcards, commas,
	// hyphens, spaces, colons and letters. No path or credential syntax.
	scheduleRE = regexp.MustCompile(`^[0-9*,\- :A-Za-z]+$`)
	commitRE   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Document is one complete backup-policy catalog from the infrastructure repository.
type Document struct {
	Revision            int               `yaml:"revision" json:"revision"`
	Authority           string            `yaml:"authority,omitempty" json:"authority,omitempty"`
	LastVerified        string            `yaml:"last_verified,omitempty" json:"last_verified,omitempty"`
	ReviewAfter         string            `yaml:"review_after,omitempty" json:"review_after,omitempty"`
	VerificationCommand string            `yaml:"verification_command,omitempty" json:"verification_command,omitempty"`
	Policies            map[string]Policy `yaml:"policies" json:"policies"`
}

// Policy is one named backup policy. Fields are value-free.
type Policy struct {
	Kind      string               `yaml:"kind" json:"kind"`
	Captures  map[string]Capture   `yaml:"captures" json:"captures"`
	Retention map[string]Retention `yaml:"retention" json:"retention"`
}

// Capture is one independently scheduled backup point and the complete set of
// logical destinations that point must write.
type Capture struct {
	Schedule        string   `yaml:"schedule" json:"schedule"`
	RandomizedDelay string   `yaml:"randomized_delay" json:"randomized_delay"`
	Destinations    []string `yaml:"destinations" json:"destinations"`
}

// Retention is the destination-specific keep policy. A zero means the class
// does not apply to that destination.
type Retention struct {
	SixHourly int `yaml:"six_hourly" json:"six_hourly"`
	Daily     int `yaml:"daily" json:"daily"`
	Monthly   int `yaml:"monthly" json:"monthly"`
}

// Parse decodes and validates a catalog document. Unknown fields are rejected.
// YAML type/syntax failures are value-free and never echo rejected scalars.
func Parse(raw []byte) (Document, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var doc Document
	if err := decoder.Decode(&doc); err != nil {
		return Document{}, sanitizeYAMLError(err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return Document{}, errors.New("backup policy catalog is invalid YAML")
	}
	if err := doc.Validate(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

// sanitizeYAMLError maps yaml.v3 errors to stable value-free messages so a
// rejected credential-shaped scalar or unknown key never appears in logs.
func sanitizeYAMLError(err error) error {
	msg := err.Error()
	line := 0
	// yaml.v3: "yaml: line N: ..."
	if _, after, ok := strings.Cut(msg, "yaml: line "); ok {
		num := ""
		for _, r := range after {
			if r < '0' || r > '9' {
				break
			}
			num += string(r)
		}
		if n, conv := strconv.Atoi(num); conv == nil {
			line = n
		}
	}
	if line > 0 {
		return fmt.Errorf("backup policy catalog is invalid YAML (line %d)", line)
	}
	return errors.New("backup policy catalog is invalid YAML")
}

// Validate checks the document against the first supported slice.
func (d Document) Validate() error {
	if d.Revision < MinCatalogRevision {
		return fmt.Errorf("backup policy catalog.revision must be >= %d", MinCatalogRevision)
	}
	if len(d.Policies) == 0 {
		return errors.New("backup policy catalog needs at least one policy")
	}
	if _, ok := d.Policies[StandardPolicy]; !ok {
		return fmt.Errorf("backup policy catalog must define %s", StandardPolicy)
	}
	for name, policy := range d.Policies {
		if !identRE.MatchString(name) {
			return fmt.Errorf("policy name is not valid")
		}
		if name != StandardPolicy && name != ShortSFTPPolicy {
			return fmt.Errorf("backup policy catalog defines unsupported policy %s in this build", name)
		}
		if err := policy.validate(name); err != nil {
			return err
		}
	}
	return nil
}

func (p Policy) validate(name string) error {
	// Field paths name known schema locations only — never supplied values.
	if name == ShortSFTPPolicy {
		return p.validateShortSFTP(name)
	}
	if p.Kind != StandardPolicy {
		return fmt.Errorf("policy %s.kind must be %s", name, StandardPolicy)
	}
	if len(p.Captures) != 2 {
		return fmt.Errorf("policy %s.captures must define exactly %s and %s", name, CaptureFrequent, CaptureDaily)
	}
	wanted := map[string][]string{
		CaptureFrequent: {DestinationMnemosyneSFTP},
		CaptureDaily:    {DestinationMnemosyneSFTP, DestinationMnemosyneB2},
	}
	for captureName, destinations := range wanted {
		capture, ok := p.Captures[captureName]
		if !ok {
			return fmt.Errorf("policy %s.captures must define exactly %s and %s", name, CaptureFrequent, CaptureDaily)
		}
		if err := validateCapture(name+".captures."+captureName, capture, destinations); err != nil {
			return err
		}
	}
	if len(p.Retention) != 2 {
		return fmt.Errorf("policy %s.retention must define the two Mnemosyne destinations", name)
	}
	sftp, ok := p.Retention[DestinationMnemosyneSFTP]
	if !ok || sftp.SixHourly < 1 || sftp.Daily < 1 || sftp.Monthly < 1 {
		return fmt.Errorf("policy %s.retention.%s must keep six_hourly, daily and monthly points", name, DestinationMnemosyneSFTP)
	}
	b2, ok := p.Retention[DestinationMnemosyneB2]
	if !ok || b2.SixHourly != 0 || b2.Daily < 1 || b2.Monthly != 0 {
		return fmt.Errorf("policy %s.retention.%s must keep daily points only", name, DestinationMnemosyneB2)
	}
	return nil
}

func (p Policy) validateShortSFTP(name string) error {
	if p.Kind != ShortSFTPPolicy {
		return fmt.Errorf("policy %s.kind must be %s", name, ShortSFTPPolicy)
	}
	if len(p.Captures) != 2 {
		return fmt.Errorf("policy %s.captures must define exactly %s and %s", name, CaptureFrequent, CaptureDaily)
	}
	wanted := map[string][]string{
		CaptureFrequent: {DestinationMnemosyneSFTP},
		CaptureDaily:    {DestinationMnemosyneSFTP},
	}
	for captureName, destinations := range wanted {
		capture, ok := p.Captures[captureName]
		if !ok {
			return fmt.Errorf("policy %s.captures must define exactly %s and %s", name, CaptureFrequent, CaptureDaily)
		}
		if err := validateCapture(name+".captures."+captureName, capture, destinations); err != nil {
			return err
		}
	}
	if len(p.Retention) != 1 {
		return fmt.Errorf("policy %s.retention must define %s only", name, DestinationMnemosyneSFTP)
	}
	sftp, ok := p.Retention[DestinationMnemosyneSFTP]
	if !ok || sftp.SixHourly < 1 || sftp.Daily < 1 || sftp.Daily > 30 || sftp.Monthly != 0 {
		return fmt.Errorf("policy %s.retention.%s must keep six_hourly and 1-30 daily points with no monthly points", name, DestinationMnemosyneSFTP)
	}
	return nil
}

func validateCapture(where string, capture Capture, destinations []string) error {
	if strings.TrimSpace(capture.Schedule) == "" || !scheduleRE.MatchString(capture.Schedule) {
		return fmt.Errorf("%s.schedule is not a value-free schedule", where)
	}
	if !delayRE.MatchString(capture.RandomizedDelay) {
		return fmt.Errorf("%s.randomized_delay must be a duration like 45m or 2h", where)
	}
	if len(capture.Destinations) != len(destinations) {
		return fmt.Errorf("%s.destinations is not the required destination set", where)
	}
	for i, destination := range destinations {
		if capture.Destinations[i] != destination {
			return fmt.Errorf("%s.destinations is not the required destination set", where)
		}
	}
	return nil
}

// ValidSourceRevision reports whether revision is a full 40-hex git commit.
func ValidSourceRevision(revision string) error {
	if !commitRE.MatchString(revision) {
		return errors.New("source revision must be a full 40-character hexadecimal git commit")
	}
	return nil
}

// Digest is a deterministic hash of the canonical policy content (revision and
// policies only). Envelope metadata and the source git commit are excluded.
func (d Document) Digest() string {
	type canonical struct {
		Revision int               `json:"revision"`
		Policies map[string]Policy `json:"policies"`
	}
	raw, err := json.Marshal(canonical{Revision: d.Revision, Policies: d.Policies})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Names returns sorted policy names.
func (d Document) Names() []string {
	names := make([]string, 0, len(d.Policies))
	for name := range d.Policies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
