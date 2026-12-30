// Package identity derives Wepwawet's stable logical identities: the URI SAN
// that binds a target to its Nostreka-CA certificate, and the forge identity of
// a bound repository.
package identity

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/nostreka/wepwawet/internal/instance"
)

// TrustDomain returns the active SPIFFE trust domain for Wepwawet certificates.
func TrustDomain() string {
	return instance.Current().TrustDomain
}

// URIPrefix returns the SPIFFE URI prefix for Wepwawet target certificates.
func URIPrefix() string {
	return instance.Current().TargetURIPrefix()
}

var targetIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// RegistryClientID is the reserved identity in the target URI namespace held
// by the control plane's own artifact-registry client leaf. The server presents it
// when streaming blobs to a target's artifact store; no machine target may
// ever enroll under it.
const RegistryClientID = "wepwawet-registry"

// RegistryClientURI is the exact SAN an artifact-store listener requires.
func RegistryClientURI() string { return URI(RegistryClientID) }

var (
	ErrNoCertificate = errors.New("identity: no verified client certificate")
	ErrNoURI         = errors.New("identity: certificate has no target URI SAN")
	ErrAmbiguousURI  = errors.New("identity: certificate has more than one target URI SAN")
)

// ValidTargetID reports whether id is a stable target identity.
func ValidTargetID(id string) bool {
	return targetIDPattern.MatchString(id)
}

// URI is the exact SAN a target certificate must carry.
func URI(targetID string) string {
	return URIPrefix() + targetID
}

// ParseURI extracts the target ID from a URI SAN. It accepts only the exact
// prefix and a valid target ID.
func ParseURI(raw string) (string, bool) {
	prefix := URIPrefix()
	if !strings.HasPrefix(raw, prefix) {
		return "", false
	}
	id := strings.TrimPrefix(raw, prefix)
	if !ValidTargetID(id) {
		return "", false
	}
	return id, true
}

// URL returns the URI SAN as a parsed URL for CSR construction.
func URL(targetID string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: TrustDomain(), Path: "/target/" + targetID}
}

// FromCertificate returns the target ID from a verified client certificate.
// CN is ignored. A request-supplied target ID is never consulted.
func FromCertificate(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", ErrNoCertificate
	}
	var found string
	for _, uri := range cert.URIs {
		id, ok := ParseURI(uri.String())
		if !ok {
			continue
		}
		if found != "" && found != id {
			return "", ErrAmbiguousURI
		}
		found = id
	}
	if found == "" {
		return "", ErrNoURI
	}
	return found, nil
}

// FromRequest returns the target ID of the verified TLS client certificate.
func FromRequest(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ErrNoCertificate
	}
	return FromCertificate(r.TLS.PeerCertificates[0])
}

// RequireTargetID is ValidTargetID with an error.
func RequireTargetID(id string) error {
	if !ValidTargetID(id) {
		return fmt.Errorf("identity: invalid target id %q", id)
	}
	return nil
}

// Executor identity. A target is a logical machine; each execution boundary
// beneath it — the system daemon, a Linux user session, a macOS user session —
// enrolls separately. The system executor keeps the bare target URI, so every
// certificate already issued stays exactly what it was; a separately enrolled
// executor extends that path with its own name.
const executorSegment = "/executor/"

// ExecutorURI is the exact SAN a user executor certificate must carry.
func ExecutorURI(targetID, executorID string) string {
	return URI(targetID) + executorSegment + executorID
}

// ExecutorURL returns the executor URI SAN as a parsed URL for CSR construction.
func ExecutorURL(targetID, executorID string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: TrustDomain(),
		Path: "/target/" + targetID + "/executor/" + executorID}
}

// ValidExecutorID reports whether id is a stable executor identity. It uses the
// target grammar: both become path elements of one URI and of local state.
func ValidExecutorID(id string) bool { return targetIDPattern.MatchString(id) }

// RequireExecutorID is ValidExecutorID with an error.
func RequireExecutorID(id string) error {
	if !ValidExecutorID(id) {
		return fmt.Errorf("identity: invalid executor id %q", id)
	}
	return nil
}

// ParseExecutorURI extracts the target and executor from a URI SAN. It accepts
// only the exact prefix and two valid identities.
func ParseExecutorURI(raw string) (targetID, executorID string, ok bool) {
	prefix := URIPrefix()
	if !strings.HasPrefix(raw, prefix) {
		return "", "", false
	}
	targetID, executorID, found := strings.Cut(strings.TrimPrefix(raw, prefix), executorSegment)
	if !found || !ValidTargetID(targetID) || !ValidExecutorID(executorID) {
		return "", "", false
	}
	return targetID, executorID, true
}

// CallerFromCertificate returns the enrolled execution boundary of a verified
// client certificate: a target with an empty executor is the system executor.
// CN is ignored, and a request-supplied identity is never consulted.
func CallerFromCertificate(cert *x509.Certificate) (targetID, executorID string, err error) {
	if cert == nil {
		return "", "", ErrNoCertificate
	}
	for _, uri := range cert.URIs {
		target, executor, ok := ParseExecutorURI(uri.String())
		if !ok {
			continue
		}
		if targetID != "" && (targetID != target || executorID != executor) {
			return "", "", ErrAmbiguousURI
		}
		targetID, executorID = target, executor
	}
	if targetID != "" {
		return targetID, executorID, nil
	}
	target, err := FromCertificate(cert)
	if err != nil {
		return "", "", err
	}
	return target, "", nil
}

// CallerFromRequest returns the execution boundary of the verified TLS client
// certificate.
func CallerFromRequest(r *http.Request) (targetID, executorID string, err error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", "", ErrNoCertificate
	}
	return CallerFromCertificate(r.TLS.PeerCertificates[0])
}
