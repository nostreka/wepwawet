package contract

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ValidateBackupIdentity checks one broker-reported destination identity
// pair before it may cross any boundary: the broker validates what it read
// from root-owned configuration, the machine API validates what a daemon
// reports, and the platform adapter validates what the store returns. The
// identities are addresses only — anything credential-bearing, escaped or
// noncanonical is rejected rather than recorded.
func ValidateBackupIdentity(primary, mirror string) error {
	if err := validatePrimaryRepository(primary); err != nil {
		return fmt.Errorf("primary repository: %w", err)
	}
	if err := validateMirrorDestination(mirror); err != nil {
		return fmt.Errorf("mirror destination: %w", err)
	}
	return nil
}

func validatePrimaryRepository(primary string) error {
	if primary == "" || len(primary) > 512 {
		return errors.New("must be a non-empty address of at most 512 bytes")
	}
	if strings.ContainsAny(primary, " \t\r\n") {
		return errors.New("must not contain whitespace")
	}
	parsed, err := url.Parse(primary)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if parsed.Scheme != "ssh" || parsed.Opaque != "" {
		return errors.New("must be an ssh:// location")
	}
	if parsed.User == nil || parsed.User.Username() == "" {
		return errors.New("must name its account user")
	}
	if _, hasPassword := parsed.User.Password(); hasPassword {
		return errors.New("must not embed a credential")
	}
	if parsed.Hostname() == "" {
		return errors.New("must name a host")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawFragment != "" {
		return errors.New("must not carry a query or fragment")
	}
	// The canonical form is exactly what the configuration says; an escaped
	// path that decodes differently is a smuggling vector, not an address.
	if parsed.EscapedPath() != parsed.Path {
		return errors.New("must use an unescaped canonical path")
	}
	if strings.Contains(parsed.Path, "..") || strings.Contains(parsed.Path, "//") {
		return errors.New("must use a canonical path")
	}
	return nil
}

func validateMirrorDestination(mirror string) error {
	if mirror == "" || len(mirror) > 512 {
		return errors.New("must be a non-empty address of at most 512 bytes")
	}
	remainder, ok := strings.CutPrefix(mirror, "b2:")
	if !ok {
		return errors.New("must be a b2: location")
	}
	if strings.ContainsAny(remainder, " \t\r\n:@?#\\") {
		return errors.New("must be a plain bucket path")
	}
	bucket, _, _ := strings.Cut(remainder, "/")
	if bucket == "" {
		return errors.New("must name its bucket")
	}
	for _, char := range bucket {
		if char != '-' && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return errors.New("bucket must be lower-case alphanumeric")
		}
	}
	if strings.Contains(remainder, "..") || strings.Contains(remainder, "//") {
		return errors.New("must use a canonical path")
	}
	return nil
}
