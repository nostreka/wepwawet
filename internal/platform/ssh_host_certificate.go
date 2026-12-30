package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/crypto/ssh"
)

const sshHostCertificateRenewBefore = 48 * time.Hour

var ErrSSHHostCertificateNotReady = errors.New("online SSH host certificate is not ready")

type SSHHostCertificateIssuer interface {
	SignSSHHostKey(context.Context, string, string, string) (authority.SignedSSHCertificate, error)
}

type SSHHostCertificateReconciler interface {
	Inspect(context.Context, Resource, SSHHostIdentity) (string, error)
	Ensure(context.Context, Resource, SSHHostIdentity) error
}

// SSHHostCertificateManager owns the short-lived online certificate of one
// disposable guest. Policy selection, authority signing and the recovery SSH
// transport remain independent checks of the same exact identity.
type SSHHostCertificateManager struct {
	Store  *store.Store
	Issuer SSHHostCertificateIssuer
	Lane   *SSHHostLane
	CAFile string
	Now    func() time.Time
}

func (m *SSHHostCertificateManager) Inspect(ctx context.Context, resource Resource,
	identity SSHHostIdentity) (string, error) {
	principal, ca, err := m.contract(resource)
	if err != nil {
		return "", err
	}
	certificate, err := m.Lane.readHostCertificate(ctx, resource)
	if err != nil {
		return "", fmt.Errorf("%w: read installed certificate: %v", ErrSSHHostCertificateNotReady, err)
	}
	if err := validateSSHHostCertificate(certificate, identity, principal, ca,
		m.now(), sshHostCertificateRenewBefore); err != nil {
		return "", fmt.Errorf("%w: %v", ErrSSHHostCertificateNotReady, err)
	}
	if err := m.Lane.probeHostCertificate(ctx, resource, principal, ca); err != nil {
		return "", fmt.Errorf("%w: strict SSH host CA probe: %v", ErrSSHHostCertificateNotReady, err)
	}
	return principal, nil
}

func (m *SSHHostCertificateManager) Ensure(ctx context.Context, resource Resource,
	identity SSHHostIdentity) error {
	principal, ca, err := m.contract(resource)
	if err != nil {
		return err
	}
	certificate, readErr := m.Lane.readHostCertificate(ctx, resource)
	if readErr == nil && validateSSHHostCertificate(certificate, identity, principal, ca,
		m.now(), sshHostCertificateRenewBefore) == nil {
		if err := m.Lane.probeHostCertificate(ctx, resource, principal, ca); err == nil {
			return nil
		}
	}
	if m.Issuer == nil {
		return errors.New("online SSH host certificate authority is not configured")
	}
	signed, err := m.Issuer.SignSSHHostKey(ctx, identity.PublicKey, principal,
		authority.SSHHostCertificateTTL)
	if err != nil {
		return fmt.Errorf("sign exact SSH host certificate: %w", err)
	}
	if err := validateSSHHostCertificate(signed.SignedKey, identity, principal, ca,
		m.now(), sshHostCertificateRenewBefore); err != nil {
		return fmt.Errorf("authority returned invalid SSH host certificate: %w", err)
	}
	if err := m.Lane.installHostCertificate(ctx, resource, signed.SignedKey); err != nil {
		return err
	}
	if err := m.Lane.probeHostCertificate(ctx, resource, principal, ca); err != nil {
		return fmt.Errorf("strict SSH host CA probe after install: %w", err)
	}
	return nil
}

func (m *SSHHostCertificateManager) contract(resource Resource) (string, ssh.PublicKey, error) {
	if m == nil || m.Store == nil || m.Lane == nil {
		return "", nil, errors.New("online SSH host certificate manager is not configured")
	}
	catalog, err := m.Store.SSHPolicyCatalog()
	if err != nil {
		return "", nil, fmt.Errorf("read SSH policy catalog: %w", err)
	}
	host, ok := catalog.Hosts[resource.Name]
	if !ok || host.Signer != sshpolicy.SignerWepwawetOnline {
		return "", nil, fmt.Errorf("host %s is not assigned to the Wepwawet online SSH signer", resource.Name)
	}
	principal := resource.Name + "." + instance.Current().PrivateDomain
	if host.CanonicalName != principal {
		return "", nil, fmt.Errorf("host %s online SSH principal is not its exact canonical name", resource.Name)
	}
	raw, err := os.ReadFile(m.CAFile)
	if err != nil {
		return "", nil, fmt.Errorf("read online SSH host CA: %w", err)
	}
	ca, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return "", nil, errors.New("online SSH host CA is not a valid public key")
	}
	return principal, ca, nil
}

func (m *SSHHostCertificateManager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func validateSSHHostCertificate(raw string, identity SSHHostIdentity, principal string,
	ca ssh.PublicKey, now time.Time, renewBefore time.Duration) error {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(identity.PublicKey))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(key) != identity.Fingerprint {
		return errors.New("QEMU-proved SSH host identity is invalid")
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(raw)))
	if err != nil {
		return errors.New("installed SSH host certificate is absent or invalid")
	}
	certificate, ok := parsed.(*ssh.Certificate)
	if !ok || certificate.CertType != ssh.HostCert || certificate.Key.Type() != ssh.KeyAlgoED25519 {
		return errors.New("installed SSH identity is not an Ed25519 host certificate")
	}
	if !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) ||
		!bytes.Equal(certificate.SignatureKey.Marshal(), ca.Marshal()) {
		return errors.New("SSH host certificate key or authority does not match")
	}
	if len(certificate.ValidPrincipals) != 1 || certificate.ValidPrincipals[0] != principal {
		return errors.New("SSH host certificate does not contain the exact canonical principal")
	}
	checker := ssh.CertChecker{IsHostAuthority: func(candidate ssh.PublicKey, _ string) bool {
		return bytes.Equal(candidate.Marshal(), ca.Marshal())
	}, Clock: func() time.Time { return now }}
	if err := checker.CheckHostKey(net.JoinHostPort(principal, "22"), &net.TCPAddr{}, certificate); err != nil {
		return fmt.Errorf("verify SSH host certificate: %w", err)
	}
	if certificate.ValidBefore <= uint64(now.Add(renewBefore).Unix()) {
		return errors.New("SSH host certificate is due for renewal")
	}
	return nil
}
