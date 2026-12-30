package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
)

type renewalGrantIssuer struct{}

func (renewalGrantIssuer) SignGrant(_ context.Context, id, side, csrPEM string) (SignedGrantLeaf, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	uri, _ := url.Parse(authority.GrantURI(id, side))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), URIs: []*url.URL{uri},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if side == "server" {
		leaf.DNSNames = []string{authority.GrantServerName(id)}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, key)
	return SignedGrantLeaf{Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, err
}

// Catches: a CAP_CHOWN-only daemon failing to renew legacy proxy-owned keys,
// or a failed issuance/repeated renewal removing proxy access or exposing a key.
// Root CI runs child processes as the actual distinct daemon/proxy principals;
// unprivileged developer runs skip rather than pretending to exercise DAC.
func TestServiceGrantRenewalPermissions(t *testing.T) {
	const daemonID = 60000
	const grantID = "sg-0123456789abcdef0123456789abcdef"
	if role := os.Getenv("WEPWAWET_GRANT_TEST_ROLE"); role != "" {
		root, side := os.Getenv("WEPWAWET_GRANT_TEST_ROOT"), os.Getenv("WEPWAWET_GRANT_TEST_SIDE")
		proxyID, err := strconv.Atoi(os.Getenv("WEPWAWET_GRANT_TEST_PROXY"))
		if err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(root, side, "key.pem")
		if role == "read" || role == "denied" {
			_, err := tls.LoadX509KeyPair(filepath.Join(root, side, "cert.pem"), keyPath)
			if role == "read" && err != nil {
				t.Fatal(err)
			}
			if role == "denied" && !os.IsPermission(err) {
				t.Fatalf("unrelated reader: %v", err)
			}
			f, err := os.OpenFile(keyPath, os.O_WRONLY, 0)
			if err == nil {
				f.Close()
				t.Fatal("read-only key allowed writing")
			}
			return
		}
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() != daemonID || !strings.Contains(string(status), "CapEff:\t0000000000000001\n") {
			t.Fatal("test daemon must have only CAP_CHOWN")
		}
		var issuer ServiceGrantIssuer = renewalGrantIssuer{}
		if role == "fail" {
			issuer = failingServiceGrantIssuer{}
		}
		_, err = ensureGrantLeaf(context.Background(), issuer, root, grantID, side, proxyID)
		_, pending := os.Stat(grantReloadMarker(root, side))
		if role == "fail" {
			if err == nil || !strings.Contains(err.Error(), "signing unavailable") {
				t.Fatalf("want signing failure, got %v", err)
			}
		} else if err != nil || pending != nil {
			t.Fatalf("renewal: %v, reload marker: %v", err, pending)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to launch distinct identities with only CAP_CHOWN")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// go test may place this executable below a root-only build directory.
	executableBytes, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			proxyID := 65532
			if side == "server" {
				proxyID = 101
			}
			// A direct /tmp directory avoids root-only ancestors of testing.TempDir.
			root, err := os.MkdirTemp("", "wepwawet-grant-permissions-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			if err := os.Chmod(root, 0o711); err != nil {
				t.Fatal(err)
			}
			helper := filepath.Join(root, "test-helper")
			if err := os.WriteFile(helper, executableBytes, 0o555); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(helper, 0o555); err != nil {
				t.Fatal(err)
			}
			if _, err := ensureGrantLeaf(context.Background(), renewalGrantIssuer{}, root, grantID, side, proxyID); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, side)
			keyPath := filepath.Join(dir, "key.pem")
			// Recreate the deployed legacy state, using generated test material only.
			for _, path := range []string{root, dir, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "ca.pem")} {
				if err := os.Chown(path, daemonID, daemonID); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(keyPath, 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(keyPath, proxyID, proxyID); err != nil {
				t.Fatal(err)
			}
			run := func(role string, uid, gid int, caps []uintptr) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, helper, "-test.run=^TestServiceGrantRenewalPermissions$", "-test.v")
				cmd.Env = append(os.Environ(), "WEPWAWET_GRANT_TEST_ROLE="+role, "WEPWAWET_GRANT_TEST_ROOT="+root,
					"WEPWAWET_GRANT_TEST_SIDE="+side, "WEPWAWET_GRANT_TEST_PROXY="+strconv.Itoa(proxyID))
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}, AmbientCaps: caps}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s uid=%d: %v\n%s", role, uid, err, out)
				}
			}
			run("read", proxyID, proxyID, nil)
			// Renewal must work, and repair legacy metadata even if issuance fails.
			for _, role := range []string{"renew", "fail", "renew"} {
				if role == "fail" {
					if err := os.Chmod(keyPath, 0o400); err != nil {
						t.Fatal(err)
					}
					if err := os.Chown(keyPath, proxyID, proxyID); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.ReadFile(keyPath)
				if err != nil {
					t.Fatal(err)
				}
				run(role, daemonID, daemonID, []uintptr{0}) // CAP_CHOWN, no DAC override.
				after, err := os.ReadFile(keyPath)
				if err != nil {
					t.Fatal(err)
				}
				if role == "fail" && string(before) != string(after) {
					t.Fatal("failed signing replaced the serving key")
				}
				if role == "renew" && string(before) == string(after) {
					t.Fatal("renewal retained the old key")
				}
				run("read", proxyID, proxyID, nil)
				run("read", daemonID, daemonID, nil)
				run("denied", 60001, 60001, nil)
			}
		})
	}
}
