package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/instance"
)

const serviceGrantRenewWindow = 15 * 24 * time.Hour

// SignedGrantLeaf is the material returned over the already authenticated
// target channel. The private key remains local.
type SignedGrantLeaf struct {
	Certificate string
	CAChain     []string
	Serial      string
	NotAfter    time.Time
}

type ServiceGrantIssuer interface {
	SignGrant(ctx context.Context, grantID, side, csrPEM string) (SignedGrantLeaf, error)
}

// ServiceGrantRuntime is the narrow Docker Compose surface of the per-grant
// proxy project. Product activation uses the ordinary Runtime independently.
type ServiceGrantRuntime interface {
	UpServiceGrant(dir, project string, replaceIngress bool) error
	StopServiceGrantIngress(dir, project string) error
	DownServiceGrant(dir, project string) error
	SignalServiceGrantProxy(project, side string) error
	ServiceGrantHealth(project, side string) (egress, ingress string, err error)
	ProbeServiceGrant(project string, port int) error
	ContainerID(project, service string) (string, error)
	ConnectGrant(network, containerID, alias string) error
}

const (
	ServiceGrantSideBoth     = "both"
	ServiceGrantSideProvider = "provider"
	ServiceGrantSideConsumer = "consumer"
)

func ServiceGrantProject(id string) string          { return contract.ServiceGrantProject(id) }
func ServiceGrantEgressHost(id string) string       { return "eg-" + shortGrantHash(id) }
func serviceGrantIngressHost(id string) string      { return "in-" + shortGrantHash(id) }
func serviceGrantConsumerNetwork(id string) string  { return contract.ServiceGrantConsumerNetwork(id) }
func serviceGrantTransportNetwork(id string) string { return contract.ServiceGrantTransportNetwork(id) }
func serviceGrantProviderNetwork(id string) string  { return contract.ServiceGrantProviderNetwork(id) }

func shortGrantHash(id string) string {
	return contract.ServiceGrantHash(id)
}

// ReconcileServiceGrants converges the complete local data plane before a
// product activation receives its egress coordinates. Revocation always stops
// ingress first; partial failure leaves the directory and payload retryable.
func ReconcileServiceGrants(ctx context.Context, rt ServiceGrantRuntime, issuer ServiceGrantIssuer,
	stateDir string, bundle *Bundle) error {
	return reconcileServiceGrants(ctx, rt, issuer, stateDir, bundle, false)
}

// prepareServiceGrants permits the provider half of a fleet grant to create
// its network and ingress before the provider unit exists. The activation then
// starts that unit and immediately runs the full reconciliation.
func prepareServiceGrants(ctx context.Context, rt ServiceGrantRuntime, issuer ServiceGrantIssuer,
	stateDir string, bundle *Bundle) error {
	return reconcileServiceGrants(ctx, rt, issuer, stateDir, bundle, true)
}

func reconcileServiceGrants(ctx context.Context, rt ServiceGrantRuntime, issuer ServiceGrantIssuer,
	stateDir string, bundle *Bundle, allowPendingProvider bool) error {
	if len(bundle.ServiceGrants) == 0 {
		return nil
	}
	for index := range bundle.ServiceGrants {
		grant := &bundle.ServiceGrants[index]
		if grant.ID == "" {
			return fmt.Errorf("service grant has no id")
		}
		if grant.Locality == "" {
			grant.Locality = "target"
		}
		if grant.Side == "" {
			grant.Side = ServiceGrantSideBoth
		}
		if grant.Locality != "target" && grant.Locality != "fleet" {
			return fmt.Errorf("service grant %s has unsupported locality %q", grant.ID, grant.Locality)
		}
		if (grant.Locality == "target" && grant.Side != ServiceGrantSideBoth) ||
			(grant.Locality == "fleet" && grant.Side != ServiceGrantSideProvider && grant.Side != ServiceGrantSideConsumer) {
			return fmt.Errorf("service grant %s has invalid %s side %q", grant.ID, grant.Locality, grant.Side)
		}
		needsClient := grant.Side != ServiceGrantSideProvider
		needsServer := grant.Side != ServiceGrantSideConsumer
		dir := filepath.Join(stateDir, "grants", grant.ID)
		project := ServiceGrantProject(grant.ID)
		if !grant.DesiredPresent {
			if err := markServiceGrantWithdrawn(dir); err != nil {
				return fmt.Errorf("service grant %s mark withdrawn: %w", grant.ID, err)
			}
			if needsServer {
				if err := rt.StopServiceGrantIngress(dir, project); err != nil {
					return fmt.Errorf("service grant %s stop ingress: %w", grant.ID, err)
				}
			}
			if err := rt.DownServiceGrant(dir, project); err != nil {
				return fmt.Errorf("service grant %s remove proxies: %w", grant.ID, err)
			}
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("service grant %s remove material: %w", grant.ID, err)
			}
			grant.ProxyHealth = "revoked"
			continue
		}
		if grant.Protocol != "http" && grant.Protocol != "h2c" && grant.Protocol != "tcp" {
			return fmt.Errorf("service grant %s has unsupported protocol %q", grant.ID, grant.Protocol)
		}
		if grant.ProducerPort <= 0 || grant.ProducerPort > 65535 {
			return fmt.Errorf("service grant %s has unusable provider port", grant.ID)
		}
		if grant.Locality == "fleet" && (grant.TransportHost == "" || grant.TransportPort <= 0 || grant.TransportPort > 65535) {
			return fmt.Errorf("service grant %s has unusable fleet transport", grant.ID)
		}
		if grant.Locality == "fleet" {
			if err := MeshBindAddress(grant.TransportHost); err != nil {
				return fmt.Errorf("service grant %s transport host: %w", grant.ID, err)
			}
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		if err := atomicGrantFile(filepath.Join(dir, "protocol"), []byte(grant.Protocol+"\n"), 0o600); err != nil {
			return fmt.Errorf("service grant %s record protocol: %w", grant.ID, err)
		}
		if err := atomicGrantFile(filepath.Join(dir, "side"), []byte(grant.Side+"\n"), 0o600); err != nil {
			return fmt.Errorf("service grant %s record side: %w", grant.ID, err)
		}
		if needsClient {
			client, err := ensureGrantLeaf(ctx, issuer, dir, grant.ID, "client", 65532)
			if err != nil {
				return fmt.Errorf("service grant %s client identity: %w", grant.ID, err)
			}
			grant.ClientSerial = client.Serial
			grant.ClientExpiresAt = client.NotAfter.UTC().Format(time.RFC3339)
		}
		if needsServer {
			server, err := ensureGrantLeaf(ctx, issuer, dir, grant.ID, "server", 101)
			if err != nil {
				return fmt.Errorf("service grant %s server identity: %w", grant.ID, err)
			}
			grant.ServerSerial = server.Serial
			grant.ServerExpiresAt = server.NotAfter.UTC().Format(time.RFC3339)
		}
		ingressConfig := ""
		envoy := ""
		if needsServer {
			ingressConfig = renderGrantIngress(*grant)
			if grant.Protocol == "http" || grant.Protocol == "h2c" {
				envoy = renderGrantEnvoy(*grant)
				ingressConfig += envoy
			}
		} else {
			ingressConfig = renderGrantEgress(*grant)
		}
		configHash := sha256.Sum256([]byte(ingressConfig))
		hash := hex.EncodeToString(configHash[:])
		previous, _ := os.ReadFile(filepath.Join(dir, "ingress-config.sha256"))
		replaceIngress := needsServer && strings.TrimSpace(string(previous)) != hash
		if replaceIngress && len(previous) > 0 {
			if err := rt.StopServiceGrantIngress(dir, project); err != nil {
				return fmt.Errorf("service grant %s stop ingress: %w", grant.ID, err)
			}
		}
		if err := writeGrantProject(dir, *grant, envoy, hash); err != nil {
			return fmt.Errorf("service grant %s write project: %w", grant.ID, err)
		}
		if err := rt.UpServiceGrant(dir, project, replaceIngress); err != nil {
			return fmt.Errorf("service grant %s start proxies: %w", grant.ID, err)
		}
		// The generated override durably owns the provider attachment, but a
		// grant created by a consumer revision must reach a provider that is
		// already running without an unrelated provider redeploy. A provider
		// that is absent, or whose stopped container has already lost its Docker
		// sandbox, self-heals in the Compose pass of this activation.
		if needsServer {
			providerID, err := rt.ContainerID(ProjectName(grant.ProducerDeployment, grant.ProducerUnit), grant.ProducerService)
			if err != nil {
				return fmt.Errorf("service grant %s provider lookup: %w", grant.ID, err)
			}
			if providerID == "" && allowPendingProvider && grant.Locality == "fleet" && grant.Side == ServiceGrantSideProvider {
				grant.ProxyHealth = "pending-provider"
				continue
			}
			if providerID != "" {
				if err := rt.ConnectGrant(serviceGrantProviderNetwork(grant.ID), providerID, grant.ProducerService); err != nil {
					if shouldDeferProviderAttachment(allowPendingProvider, err) {
						grant.ProxyHealth = "pending-provider"
						continue
					}
					return fmt.Errorf("service grant %s provider attachment: %w", grant.ID, err)
				}
				if grant.ProxyHealth == "pending-provider" {
					if err := rt.UpServiceGrant(dir, project, true); err != nil {
						return fmt.Errorf("service grant %s restart ingress after provider bootstrap: %w", grant.ID, err)
					}
				}
			}
		}
		if err := reloadServiceGrantIdentities(rt, dir, grant.ID, grant.Protocol); err != nil {
			return fmt.Errorf("service grant %s %w", grant.ID, err)
		}
		// Ghostunnel exits when the ingress name is not resolvable yet and the
		// restart policy brings it back, so one instant snapshot would fail a
		// healthy converging grant. Poll briefly before giving up.
		var egress, ingress string
		var err error
		deadline := time.Now().Add(30 * time.Second)
		for {
			egress, ingress, err = rt.ServiceGrantHealth(project, grant.Side)
			if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil {
			return fmt.Errorf("service grant %s health: %w", grant.ID, err)
		}
		grant.ProxyHealth = "egress=" + egress + ",ingress=" + ingress
		if grant.Locality == "fleet" && grant.Side == ServiceGrantSideConsumer {
			if err := rt.ProbeServiceGrant(project, grant.ProducerPort); err != nil {
				return fmt.Errorf("service grant %s transport probe: %w", grant.ID, err)
			}
			grant.ProxyHealth += ",transport=ready"
		}
		// Clear a previous interrupted withdrawal only after the new
		// activation has proved its replacement proxies are running.
		if err := os.Remove(filepath.Join(dir, serviceGrantWithdrawnMarker)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("service grant %s clear withdrawal marker: %w", grant.ID, err)
		}
	}
	return nil
}

func hasPendingServiceGrantProvider(bundle Bundle) bool {
	for _, grant := range bundle.ServiceGrants {
		if grant.DesiredPresent && grant.Side != ServiceGrantSideConsumer && grant.ProxyHealth == "pending-provider" {
			return true
		}
	}
	return false
}

func shouldDeferProviderAttachment(allowPendingProvider bool, err error) bool {
	return allowPendingProvider && errors.Is(err, errContainerNetworkSandboxUnavailable)
}

func serviceGrantReceipt(grants []ServiceGrant) []map[string]any {
	out := make([]map[string]any, 0, len(grants))
	for _, grant := range grants {
		out = append(out, map[string]any{
			"id": grant.ID, "side": grant.Side,
			"ingress_generation": grant.IngressGeneration, "egress_generation": grant.EgressGeneration,
			"caller":   grant.ConsumerDeployment + "/" + grant.ConsumerUnit + "/" + grant.ConsumerService,
			"export":   grant.ProducerDeployment + "/" + grant.ProducerService,
			"protocol": grant.Protocol, "capabilities": grant.Capabilities,
			"client_serial": grant.ClientSerial, "client_expires_at": grant.ClientExpiresAt,
			"server_serial": grant.ServerSerial, "server_expires_at": grant.ServerExpiresAt,
			"proxy_health": grant.ProxyHealth,
		})
	}
	return out
}

func withServiceGrantStatuses(result string, grants []ServiceGrant) (string, error) {
	if len(grants) == 0 {
		return result, nil
	}
	receipt, err := decodeReceipt(result)
	if err != nil {
		return result, err
	}
	receipt["service_grants"] = serviceGrantReceipt(grants)
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return result, err
	}
	return string(encoded), nil
}

// RenewServiceGrantLeaves rotates locally held proxy identities independently
// of product activation. Envoy watches its SDS directory; Ghostunnel reloads
// the affected side through SIGUSR1. Every grant is attempted: one grant's
// failure is reported without leaving the grants after it to expire.
func RenewServiceGrantLeaves(ctx context.Context, rt ServiceGrantRuntime, issuer ServiceGrantIssuer, stateDir string) error {
	return eachLocalServiceGrant(stateDir, func(id, dir, protocol, side string) error {
		var clientErr, serverErr error
		if side != ServiceGrantSideProvider {
			if _, err := ensureGrantLeaf(ctx, issuer, dir, id, "client", 65532); err != nil {
				clientErr = fmt.Errorf("client renewal: %w", err)
			}
		}
		if side != ServiceGrantSideConsumer {
			if _, err := ensureGrantLeaf(ctx, issuer, dir, id, "server", 101); err != nil {
				serverErr = fmt.Errorf("server renewal: %w", err)
			}
		}
		return errors.Join(clientErr, serverErr, reloadServiceGrantIdentities(rt, dir, id, protocol))
	})
}

// serviceGrantRecoveryRuntime is the one read and the one write recovery needs.
type serviceGrantRecoveryRuntime interface {
	HealthRuntime
	StartServiceGrant(dir, project string) error
}

// recoverServiceGrantProxies starts the proxies of applied grants that Docker
// has left stopped, as it can after a host reboot, and returns the grants it
// restarted. It runs Compose only inside the grant's own project, so no
// product container is touched.
func recoverServiceGrantProxies(journal *Journal, rt serviceGrantRecoveryRuntime, stateDir string) ([]string, error) {
	grants, err := journal.serviceGrantReceipts()
	if err != nil {
		return nil, err
	}
	applied := make(map[string]string, len(grants))
	for _, grant := range grants {
		applied[grant.ID] = grant.Side
	}
	var recovered []string
	err = eachLocalServiceGrant(stateDir, func(id, dir, _, side string) error {
		// A directory alone does not establish a successful activation.
		if applied[id] != side {
			return nil
		}
		if _, err := os.Stat(filepath.Join(dir, "compose.yaml")); err != nil {
			return fmt.Errorf("read applied project: %w", err)
		}
		stopped := false
		if side != ServiceGrantSideProvider {
			stopped = grantProxyStopped(inspectGrantProxy(rt, id, "egress"))
		}
		if side != ServiceGrantSideConsumer {
			stopped = stopped || grantProxyStopped(inspectGrantProxy(rt, id, "ingress"))
		}
		if !stopped {
			return nil
		}
		if err := rt.StartServiceGrant(dir, ServiceGrantProject(id)); err != nil {
			return fmt.Errorf("restart proxies: %w", err)
		}
		recovered = append(recovered, id)
		return nil
	})
	return recovered, err
}

// grantProxyStopped is true only for the states Docker's restart policy will
// not leave on its own. A restarting, paused or uninspectable proxy is not one.
func grantProxyStopped(state string) bool {
	return state == "absent" || state == "created" || state == "exited" || state == "dead"
}

const serviceGrantWithdrawnMarker = "withdrawn"

// markServiceGrantWithdrawn records a started revocation inside the grant's own
// directory. A revocation that fails halfway keeps that directory for its
// retry; the marker keeps recovery and renewal from reviving the grant until
// the retry removes it.
func markServiceGrantWithdrawn(dir string) error {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	return atomicGrantFile(filepath.Join(dir, serviceGrantWithdrawnMarker), nil, 0o600)
}

// eachLocalServiceGrant visits every grant this target holds and has not
// started revoking. A grant that is unreadable or fails its visit never hides
// the others: its error is joined into the result after all were visited.
func eachLocalServiceGrant(stateDir string, visit func(id, dir, protocol, side string) error) error {
	root := filepath.Join(stateDir, "grants")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		dir := filepath.Join(root, id)
		if _, err := os.Stat(filepath.Join(dir, serviceGrantWithdrawnMarker)); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			failures = append(failures, fmt.Errorf("service grant %s read withdrawal marker: %w", id, err))
			continue
		}
		protocol, side, err := readLocalServiceGrant(dir)
		if err == nil {
			err = visit(id, dir, protocol, side)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("service grant %s %w", id, err))
		}
	}
	return errors.Join(failures...)
}

func readLocalServiceGrant(dir string) (protocol, side string, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, "protocol"))
	if err != nil {
		return "", "", fmt.Errorf("read protocol: %w", err)
	}
	protocol = strings.TrimSpace(string(raw))
	if protocol != "http" && protocol != "h2c" && protocol != "tcp" {
		return "", "", fmt.Errorf("has unsupported recorded protocol %q", protocol)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "side"))
	if err != nil {
		return "", "", fmt.Errorf("read side: %w", err)
	}
	side = strings.TrimSpace(string(raw))
	if side != ServiceGrantSideBoth && side != ServiceGrantSideProvider && side != ServiceGrantSideConsumer {
		return "", "", fmt.Errorf("has unsupported recorded side %q", side)
	}
	return protocol, side, nil
}

func grantReloadMarker(root, leaf string) string {
	return filepath.Join(root, leaf+".reload-pending")
}

// reloadServiceGrantIdentities makes each proxy adopt a leaf written since its
// last successful reload. ensureGrantLeaf leaves the marker before it replaces
// the pair and only a successful reload removes it, so a failed reload is
// retried by the next pass although the leaf itself is no longer due.
func reloadServiceGrantIdentities(rt ServiceGrantRuntime, dir, id, protocol string) error {
	project := ServiceGrantProject(id)
	reload := func(leaf string, apply func() error) error {
		marker := grantReloadMarker(dir, leaf)
		if _, err := os.Stat(marker); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
		if err := apply(); err != nil {
			return err
		}
		return os.Remove(marker)
	}
	serverErr := reload("server", func() error {
		if protocol == "tcp" {
			return rt.SignalServiceGrantProxy(project, "ingress")
		}
		return writeGrantSDS(dir)
	})
	if serverErr != nil {
		serverErr = fmt.Errorf("ingress reload: %w", serverErr)
	}
	clientErr := reload("client", func() error {
		return rt.SignalServiceGrantProxy(project, "egress")
	})
	if clientErr != nil {
		clientErr = fmt.Errorf("egress reload: %w", clientErr)
	}
	return errors.Join(serverErr, clientErr)
}

func ensureGrantLeaf(ctx context.Context, issuer ServiceGrantIssuer, root, grantID, side string, proxyGID int) (SignedGrantLeaf, error) {
	dir := filepath.Join(root, side)
	mode := os.FileMode(0o711)
	if side == "server" {
		// Envoy watches the CA file's parent directory before accepting its
		// listener configuration. Only the daemon and proxy can read the key.
		mode = 0o755
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return SignedGrantLeaf{}, err
	}
	// The daemon owns the directory across retries while the proxy identity
	// keys inside it are shared read-only with the proxy group. Execute-only
	// access lets the proxy open those files without enumerating or rewriting the
	// directory. Reclaiming an older container-owned directory makes a failed
	// issuance retryable after the daemon has already handed it off once.
	if err := os.Chown(dir, os.Geteuid(), os.Getegid()); err != nil {
		return SignedGrantLeaf{}, err
	}
	if err := os.Chmod(dir, mode); err != nil {
		return SignedGrantLeaf{}, err
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := ensureGrantKeyAccess(keyPath, proxyGID); err != nil {
		return SignedGrantLeaf{}, err
	}
	if metadata, err := certfile.FileMetadata(certPath); err == nil &&
		!certfile.NeedsRenew(mustGrantLeaf(certPath), time.Now(), serviceGrantRenewWindow) {
		return SignedGrantLeaf{Serial: metadata.Serial, NotAfter: metadata.NotAfter}, nil
	}
	csrPEM, keyPEM, err := grantCSR(grantID)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	signed, err := issuer.SignGrant(ctx, grantID, side, csrPEM)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	certPEM := certfile.BundlePEM(signed.Certificate, signed.CAChain)
	if err := validateGrantLeaf(certPEM, keyPEM, grantID, side); err != nil {
		return SignedGrantLeaf{}, err
	}
	if err := atomicGrantFile(grantReloadMarker(root, side), nil, 0o600); err != nil {
		return SignedGrantLeaf{}, err
	}
	if err := certfile.AtomicReplace(certPath, keyPath, certPEM, keyPEM); err != nil {
		return SignedGrantLeaf{}, err
	}
	if err := ensureGrantKeyAccess(keyPath, proxyGID); err != nil {
		return SignedGrantLeaf{}, err
	}
	if err := os.Chmod(certPath, 0o444); err != nil {
		return SignedGrantLeaf{}, err
	}
	ca := strings.Join(signed.CAChain, "\n") + "\n"
	if err := atomicGrantFile(filepath.Join(dir, "ca.pem"), []byte(ca), 0o444); err != nil {
		return SignedGrantLeaf{}, err
	}
	metadata, err := certfile.FileMetadata(certPath)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	return SignedGrantLeaf{Certificate: signed.Certificate, CAChain: signed.CAChain,
		Serial: metadata.Serial, NotAfter: metadata.NotAfter}, nil
}

// The daemon must read both the staged and previous pair during replacement.
// Proxies already run with their own GID; no extra group or capability is needed.
// Reconcile older proxy-owned 0400 keys before even the not-due/issuance paths.
func ensureGrantKeyAccess(path string, proxyGID int) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok {
		return fmt.Errorf("service grant key is not a regular file with ownership metadata")
	}
	if err := os.Chown(path, os.Geteuid(), proxyGID); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o440); err != nil {
		// A failed chmod leaves the old mode intact. Restore its old reader rather
		// than stranding a legacy owner-only key with the daemon as its owner.
		return errors.Join(err, os.Chown(path, int(stat.Uid), int(stat.Gid)))
	}
	return nil
}

func mustGrantLeaf(path string) *x509.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	leaf, _ := certfile.ParseLeaf(raw)
	return leaf
}

func grantCSR(grantID string) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: grantID}}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func validateGrantLeaf(certPEM, keyPEM, grantID, side string) error {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	wantURI, _ := url.Parse(authority.GrantURI(grantID, side))
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != wantURI.String() {
		return fmt.Errorf("signed grant leaf has the wrong URI SAN")
	}
	wantUsage := x509.ExtKeyUsageClientAuth
	if side == "server" {
		wantUsage = x509.ExtKeyUsageServerAuth
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != authority.GrantServerName(grantID) {
			return fmt.Errorf("signed grant server leaf has the wrong DNS SAN")
		}
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != wantUsage {
		return fmt.Errorf("signed grant leaf has the wrong extended key usage")
	}
	return nil
}

func atomicGrantFile(path string, body []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, body, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func writeGrantProject(dir string, grant ServiceGrant, ingress, hash string) error {
	cfg := instance.Current()
	if (grant.Side != ServiceGrantSideProvider || grant.Protocol == "tcp") && cfg.ServiceGrantGhostunnelImage == "" {
		return fmt.Errorf("%s is required for service grants", instance.EnvServiceGrantGhostunnelImage)
	}
	if grant.Side != ServiceGrantSideConsumer && grant.Protocol != "tcp" && cfg.ServiceGrantEnvoyImage == "" {
		return fmt.Errorf("%s is required for HTTP/h2c service grants", instance.EnvServiceGrantEnvoyImage)
	}
	compose := renderGrantCompose(grant)
	if err := atomicGrantFile(filepath.Join(dir, "compose.yaml"), []byte(compose), 0o600); err != nil {
		return err
	}
	if grant.Side != ServiceGrantSideConsumer && (grant.Protocol == "http" || grant.Protocol == "h2c") {
		if err := atomicGrantFile(filepath.Join(dir, "envoy.yaml"), []byte(ingress), 0o444); err != nil {
			return err
		}
		if err := os.Chown(filepath.Join(dir, "envoy.yaml"), 101, 101); err != nil {
			return err
		}
		if err := writeGrantSDS(dir); err != nil {
			return err
		}
	}
	return atomicGrantFile(filepath.Join(dir, "ingress-config.sha256"), []byte(hash+"\n"), 0o600)
}

func writeGrantSDS(dir string) error {
	sdsDir := filepath.Join(dir, "sds")
	if err := os.MkdirAll(sdsDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(sdsDir, 0o755); err != nil {
		return err
	}
	sds := fmt.Sprintf(`resources:
- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
  name: grant_server_cert
  tls_certificate:
    certificate_chain: { filename: /pki/cert.pem }
    private_key: { filename: /pki/key.pem }
`)
	if err := atomicGrantFile(filepath.Join(sdsDir, "server-cert.yaml"), []byte(sds), 0o444); err != nil {
		return err
	}
	return os.Chown(filepath.Join(sdsDir, "server-cert.yaml"), 101, 101)
}

func renderGrantCompose(grant ServiceGrant) string {
	body := "services:\n"
	if grant.Side != ServiceGrantSideProvider {
		body += renderGrantEgress(grant)
	}
	if grant.Side != ServiceGrantSideConsumer {
		body += renderGrantIngress(grant)
	}
	return body + renderGrantNetworks(grant)
}

func renderGrantEgress(grant ServiceGrant) string {
	targetHost, targetPort := serviceGrantIngressHost(grant.ID), 8443
	if grant.Locality == "fleet" {
		targetHost, targetPort = grant.TransportHost, grant.TransportPort
	}
	return fmt.Sprintf(`  egress:
    image: %s
    user: "65532:65532"
    restart: unless-stopped
    command:
      - client
      - --listen=0.0.0.0:%d
      - --unsafe-listen
      - --target=%s:%d
      - --cert=/pki/cert.pem
      - --key=/pki/key.pem
      - --cacert=/pki/ca.pem
      - --verify-uri=%s
      - --override-server-name=%s
    volumes:
      - ./client:/pki:ro
    networks:
      consumer:
        aliases: [%s]
      transport: {}
`, instance.Current().ServiceGrantGhostunnelImage, grant.ProducerPort, targetHost, targetPort,
		authority.GrantURI(grant.ID, "server"), authority.GrantServerName(grant.ID), grant.EgressHost)
}

func renderGrantIngress(grant ServiceGrant) string {
	ports := ""
	transport := fmt.Sprintf("      transport:\n        aliases: [%s]\n", serviceGrantIngressHost(grant.ID))
	if grant.Locality == "fleet" {
		ports = fmt.Sprintf("    ports:\n      - %q\n", fmt.Sprintf("%s:%d:8443", grant.TransportHost, grant.TransportPort))
		transport = "      transport: {}\n"
	}
	if grant.Protocol == "tcp" {
		return fmt.Sprintf(`  ingress:
    image: %s
    user: "101:101"
    restart: unless-stopped
    command:
      - server
      - --listen=0.0.0.0:8443
      - --target=%s:%d
      - --unsafe-target
      - --cert=/pki/cert.pem
      - --key=/pki/key.pem
      - --cacert=/pki/ca.pem
      - --allow-uri=%s
    volumes:
      - ./server:/pki:ro
%s    networks:
%s      provider: {}
`, instance.Current().ServiceGrantGhostunnelImage, grant.ProducerService, grant.ProducerPort,
			authority.GrantURI(grant.ID, "client"), ports, transport)
	}
	return fmt.Sprintf(`  ingress:
    image: %s
    user: "101:101"
    restart: unless-stopped
    volumes:
      - ./envoy.yaml:/etc/envoy/envoy.yaml:ro
      - ./sds:/etc/envoy/sds:ro
      - ./server:/pki:ro
%s    networks:
%s      provider: {}
`, instance.Current().ServiceGrantEnvoyImage, ports, transport)
}

func renderGrantNetworks(grant ServiceGrant) string {
	body := "networks:\n"
	if grant.Side != ServiceGrantSideProvider {
		body += fmt.Sprintf("  consumer:\n    name: %s\n    internal: true\n", serviceGrantConsumerNetwork(grant.ID))
		body += fmt.Sprintf("  transport:\n    name: %s\n", serviceGrantTransportNetwork(grant.ID))
		if grant.Locality == "target" {
			body += "    internal: true\n"
		}
	}
	if grant.Side != ServiceGrantSideConsumer {
		if grant.Locality == "target" && grant.Side == ServiceGrantSideProvider {
			body += fmt.Sprintf("  transport:\n    name: %s\n    internal: true\n", serviceGrantTransportNetwork(grant.ID))
		}
		if grant.Locality == "fleet" && grant.Side == ServiceGrantSideProvider {
			body += fmt.Sprintf("  transport:\n    name: %s\n", serviceGrantTransportNetwork(grant.ID))
		}
		body += fmt.Sprintf("  provider:\n    name: %s\n    internal: true\n", serviceGrantProviderNetwork(grant.ID))
	}
	return body
}

func renderGrantEnvoy(grant ServiceGrant) string {
	capabilities := append([]string(nil), grant.Capabilities...)
	sort.Strings(capabilities)
	http2 := ""
	if grant.Protocol == "h2c" {
		http2 = `
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config:
          http2_protocol_options: {}`
	}
	caller := grant.ConsumerDeployment + "/" + grant.ConsumerUnit + "/" + grant.ConsumerService
	return fmt.Sprintf(`node:
  id: %s
  cluster: wepwawet-service-grant
static_resources:
  listeners:
  - name: ingress
    address:
      socket_address: { address: 0.0.0.0, port_value: 8443 }
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          require_client_certificate: true
          common_tls_context:
            tls_certificate_sds_secret_configs:
            - name: grant_server_cert
              sds_config:
                path_config_source:
                  path: /etc/envoy/sds/server-cert.yaml
                  watched_directory: { path: /etc/envoy/sds }
            validation_context:
              trusted_ca: { filename: /pki/ca.pem }
              match_typed_subject_alt_names:
              - san_type: URI
                matcher: { exact: %q }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress
          codec_type: AUTO
          upgrade_configs:
          - upgrade_type: websocket
          route_config:
            name: grant
            virtual_hosts:
            - name: provider
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                route: { cluster: provider, timeout: 0s }
              request_headers_to_add:
              - header: { key: X-Wepwawet-Caller, value: %q }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: X-Wepwawet-Grant, value: %q }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: X-Wepwawet-Capabilities, value: %q }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
                keep_empty_value: true
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: provider
    type: STRICT_DNS%s
    dns_lookup_family: V4_ONLY
    load_assignment:
      cluster_name: provider
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: %s, port_value: %d }
`, grant.ID, authority.GrantURI(grant.ID, "client"), caller, grant.ID,
		strings.Join(capabilities, ","), http2, grant.ProducerService, grant.ProducerPort)
}
