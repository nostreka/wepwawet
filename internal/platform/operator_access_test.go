package platform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/crypto/ssh"
)

// Catches: provisioning reporting operator access ready while fleet certificates
// remain unusable, authorize the wrong principal, or lose recovery/idempotent repair;
// or the maintenance observer principal running anything but the published observer.
func TestSSHOperatorAccessReconcilesCertificateLogin(t *testing.T) {
	if os.Getenv("WEPWAWET_TEST_SSHD") != "1" {
		t.Skip("set WEPWAWET_TEST_SSHD=1 in a disposable root Alpine container")
	}
	if os.Geteuid() != 0 {
		t.Fatal("refusing to alter the SSH fixture outside a root container")
	}
	if _, err := os.Stat("/etc/alpine-release"); err != nil {
		t.Fatal("refusing to alter the SSH fixture outside an Alpine container")
	}
	if _, dockerErr := os.Stat("/.dockerenv"); dockerErr != nil {
		if _, containerErr := os.Stat("/run/.containerenv"); containerErr != nil {
			t.Fatal("refusing to alter the SSH fixture outside a disposable container")
		}
	}

	const (
		hostName  = "fixture"
		loginUser = "weptest"
		principal = "nostreka-infra-admin"
	)
	dir := t.TempDir()
	runCommand(t, nil, "adduser", "-D", "-h", "/home/"+loginUser, "-s", "/bin/sh", loginUser)
	runCommand(t, nil, "passwd", "-d", loginUser)
	account, err := user.Lookup(loginUser)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)

	recoveryKeyFile := filepath.Join(dir, "recovery")
	recovery := writeOperatorTestKey(t, recoveryKeyFile)
	operatorKeysFile := filepath.Join(dir, "operator-keys.pub")
	writeTestFile(t, operatorKeysFile, ssh.MarshalAuthorizedKey(recovery.PublicKey()), 0o600)
	authorizedKeys := "/home/" + loginUser + "/.ssh/authorized_keys"
	if err := os.MkdirAll(filepath.Dir(authorizedKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, authorizedKeys, ssh.MarshalAuthorizedKey(recovery.PublicKey()), 0o600)
	if err := os.Chown(filepath.Dir(authorizedKeys), uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(authorizedKeys, uid, gid); err != nil {
		t.Fatal(err)
	}

	ca := newOperatorTestSigner(t)
	caFile := filepath.Join(dir, "user-ca.pub")
	writeTestFile(t, caFile, ssh.MarshalAuthorizedKey(ca.PublicKey()), 0o600)
	validCertificate := operatorTestCertificate(t, ca, newOperatorTestSigner(t), principal)
	wrongCertificate := operatorTestCertificate(t, ca, newOperatorTestSigner(t), "unrelated-admin")
	observerCertificate := operatorTestCertificate(t, ca, newOperatorTestSigner(t), "nostreka-maintenance-observer")
	const observerPath = "/usr/local/libexec/nostreka-maintenance-observer"
	observerBody := []byte("#!/bin/sh\necho observer-ran\n")
	observerSum := sha256.Sum256(observerBody)

	hostKeyFile := filepath.Join(dir, "host-key")
	hostKey := writeOperatorTestKey(t, hostKeyFile)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	if err := os.RemoveAll("/etc/ssh/sshd_config.d"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	sshdConfig := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile .ssh/authorized_keys
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers %s
StrictModes yes
LogLevel ERROR
Include /etc/ssh/sshd_config.d/*.conf
`, port, hostKeyFile, filepath.Join(dir, "sshd.pid"), loginUser)
	writeTestFile(t, "/etc/ssh/sshd_config", []byte(sshdConfig), 0o600)
	runCommand(t, nil, "/usr/sbin/sshd", "-t")

	pidFile := filepath.Join(dir, "fixture.pid")
	failReload := filepath.Join(dir, "fail-reload")
	reloadCalls := filepath.Join(dir, "reload-calls")
	if _, err := os.Stat("/usr/local/bin/systemctl"); !os.IsNotExist(err) {
		t.Fatal("refusing to replace an existing systemctl")
	}
	shim := fmt.Sprintf(`#!/bin/sh
set -eu
test "$#" -eq 2 && test "$1" = reload && test "$2" = ssh.service
printf 'call\n' >>'%s'
if test -e '%s'; then rm -f '%s'; exit 1; fi
pid=$(cat '%s')
test "$(readlink "/proc/$pid/exe")" = /usr/sbin/sshd
kill -HUP "$pid"
`, reloadCalls, failReload, failReload, pidFile)
	writeTestFile(t, "/usr/local/bin/systemctl", []byte(shim), 0o755)
	writeTestFile(t, "/etc/sudoers.d/wepwawet-test", []byte(loginUser+" ALL=(root) NOPASSWD: /bin/sh\n"), 0o440)

	logFile, err := os.Create(filepath.Join(dir, "sshd.log"))
	if err != nil {
		t.Fatal(err)
	}
	sshd := exec.Command("/usr/sbin/sshd", "-D", "-e")
	sshd.Stdout, sshd.Stderr = logFile, logFile
	if err := sshd.Start(); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, pidFile, []byte(strconv.Itoa(sshd.Process.Pid)+"\n"), 0o600)
	t.Cleanup(func() {
		_ = sshd.Process.Signal(syscall.SIGTERM)
		_ = sshd.Wait()
		_ = logFile.Close()
	})
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	waitForOperatorTestSSHD(t, endpoint, filepath.Join(dir, "sshd.log"))

	if err := operatorTestLogin(endpoint, loginUser, recovery); err != nil {
		t.Fatalf("recovery login before Ensure: %v", err)
	}
	if err := operatorTestLogin(endpoint, loginUser, validCertificate); err == nil {
		t.Fatal("fleet certificate worked before Ensure")
	}

	database, err := store.Open(filepath.Join(dir, "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	policy := sshpolicy.Document{Revision: 1, Hosts: map[string]sshpolicy.Host{
		hostName: {Authentication: "certificate", CanonicalName: hostName + ".example.net",
			Signer: sshpolicy.SignerWepwawetOnline, User: loginUser, Port: port},
	}, MaintenanceObserver: &sshpolicy.MaintenanceObserver{SHA256: hex.EncodeToString(observerSum[:]),
		ContentBase64: base64.StdEncoding.EncodeToString(observerBody)}}
	if _, err := database.ApplySSHPolicyCatalog(policy, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	lane, err := NewSSHHostLane(recoveryKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	resource := Resource{Name: hostName, RecoverySSH: &RecoverySSH{
		Endpoint: endpoint, User: loginUser, HostKeySHA256: ssh.FingerprintSHA256(hostKey.PublicKey()),
		hostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	}}
	access, err := NewSSHOperatorAccess(lane, database, operatorKeysFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	configured, err := access.Inspect(context.Background(), resource)
	if err != nil || configured {
		t.Fatalf("initial Inspect = %t, %v; operator keys alone must not be ready", configured, err)
	}

	writeTestFile(t, failReload, []byte("fail once\n"), 0o600)
	if err := access.Ensure(context.Background(), resource); err == nil {
		t.Fatal("Ensure succeeded despite the failed sshd reload")
	}
	configured, err = access.Inspect(context.Background(), resource)
	if err != nil || configured {
		t.Fatalf("Inspect after failed reload = %t, %v", configured, err)
	}
	if err := access.Ensure(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	// The fixture reload sends SIGHUP asynchronously; wait for sshd to listen again.
	if err := waitForOperatorTestLogin(endpoint, loginUser, validCertificate); err != nil {
		t.Fatalf("fleet certificate after Ensure: %v", err)
	}
	configured, err = access.Inspect(context.Background(), resource)
	if err != nil || !configured {
		t.Fatalf("Inspect after repair = %t, %v", configured, err)
	}
	if err := operatorTestLogin(endpoint, loginUser, wrongCertificate); err == nil {
		t.Fatal("certificate with the wrong principal was accepted")
	}
	if err := operatorTestLogin(endpoint, loginUser, recovery); err != nil {
		t.Fatalf("recovery login after Ensure: %v", err)
	}
	if err := access.Ensure(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(reloadCalls)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(calls), "call\n"); got != 2 {
		t.Fatalf("systemctl reload calls = %d, want failed attempt plus one repair", got)
	}

	// The observer principal runs only the published bytes, whatever it asks for.
	if output, err := operatorTestOutput(endpoint, loginUser, observerCertificate, "id"); err != nil ||
		strings.TrimSpace(output) != "observer-ran" {
		t.Fatalf("observer principal ran %q, %v; want only the forced observer", output, err)
	}
	if err := os.WriteFile(observerPath, append(observerBody, []byte("id\n")...), 0o755); err != nil {
		t.Fatal(err)
	}
	configured, err = access.Inspect(context.Background(), resource)
	if err != nil || configured {
		t.Fatalf("Inspect with a changed observer = %t, %v", configured, err)
	}
	if err := access.Ensure(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	if installed, err := os.ReadFile(observerPath); err != nil || !bytes.Equal(installed, observerBody) {
		t.Fatalf("observer after repair = %q, %v; want the published bytes", installed, err)
	}
}

func newOperatorTestSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func writeOperatorTestKey(t *testing.T, path string) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, pem.EncodeToMemory(block), 0o600)
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func operatorTestCertificate(t *testing.T, ca, key ssh.Signer, principal string) ssh.Signer {
	t.Helper()
	now := time.Now()
	certificate := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert,
		KeyId: principal, ValidPrincipals: []string{principal},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix())}
	if err := certificate.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func operatorTestLogin(endpoint, loginUser string, signer ssh.Signer) error {
	_, err := operatorTestOutput(endpoint, loginUser, signer, "true")
	return err
}

func operatorTestOutput(endpoint, loginUser string, signer ssh.Signer, command string) (string, error) {
	client, err := ssh.Dial("tcp", endpoint, &ssh.ClientConfig{User: loginUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout: 2 * time.Second})
	if err != nil {
		return "", err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	output, err := session.Output(command)
	return string(output), err
}

func waitForOperatorTestLogin(endpoint, loginUser string, signer ssh.Signer) error {
	deadline := time.Now().Add(3 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		if err = operatorTestLogin(endpoint, loginUser, signer); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

func waitForOperatorTestSSHD(t *testing.T, endpoint, logPath string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", endpoint, 100*time.Millisecond)
		if err == nil {
			connection.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	log, _ := os.ReadFile(logPath)
	t.Fatalf("sshd did not listen on %s: %s", endpoint, log)
}

func runCommand(t *testing.T, input []byte, name string, args ...string) {
	t.Helper()
	command := exec.Command(name, args...)
	command.Stdin = strings.NewReader(string(input))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", name, err, output)
	}
}

func writeTestFile(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
}
