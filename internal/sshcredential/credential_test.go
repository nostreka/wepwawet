package sshcredential

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"golang.org/x/crypto/ssh"
)

// Catches: executor SSH access losing its local key or selected path, replacing
// a still-valid certificate after a signer failure, accepting a mismatched CA,
// leaving material behind after the final consumer retires, or replacing a
// dedicated appliance key during certificate renewal, or consulting the
// owner's ambient SSH agent for either certificate-backed host.
func TestSSHCredentialLifecycle(t *testing.T) {
	_, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPrivate, _ := ed25519.GenerateKey(rand.Reader)
	wrongCA, _ := ssh.NewSignerFromKey(wrongPrivate)

	var mu sync.Mutex
	serial := uint64(1)
	fail, mismatch := false, false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "signer unavailable", http.StatusBadGateway)
			return
		}
		var request SignRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKey))
		if err != nil {
			http.Error(w, "bad public key", http.StatusBadRequest)
			return
		}
		now := time.Now()
		principal := "nostreka-infra-admin"
		extensions := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
		if request.Binding == contract.BindingSSHComputerUse {
			principal = "nostreka-computer-use-jamie"
			extensions = map[string]string{}
		}
		cert := &ssh.Certificate{
			Key: public, Serial: serial, CertType: ssh.UserCert,
			KeyId: "operator@hickory", ValidPrincipals: []string{principal},
			ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()),
			Permissions: ssh.Permissions{Extensions: extensions},
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			http.Error(w, "sign failed", http.StatusInternalServerError)
			return
		}
		caPublic := ca.PublicKey()
		if mismatch {
			caPublic = wrongCA.PublicKey()
		}
		response := SignResponse{
			SignedKey:    string(ssh.MarshalAuthorizedKey(cert)),
			CAPublicKey:  string(ssh.MarshalAuthorizedKey(caPublic)),
			PolicyDigest: request.PolicyDigest,
			DeviceHosts:  map[string]string{"cabin-haos": "cabin-haos.example.net"},
			ClientConfig: "Host cabin-haos cabin-haos-lan\n  HostName 100.64.0.11\n  HostKeyAlias cabin-haos.example.net\n\nHost cedar\n  HostName cedar.example.net\n  User jamie\n  Port 22\n  HostKeyAlias cedar.example.net\n",
		}
		if request.Binding == contract.BindingSSHComputerUse {
			response.ClientConfig = "Host juniper juniper.example.net\n  HostName juniper.example.net\n  User jamie\n  Port 22\n  HostKeyAlias juniper.example.net\n"
			response.ClientRoot = "/home/jamie/.config/wepwawet/bindings/ssh-computer-use"
			authority := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))) + " Nostreka SSH Host CA 2026"
			policy := sshpolicy.Document{HostAuthorities: sshpolicy.HostAuthorities{Offline: authority},
				Hosts: map[string]sshpolicy.Host{"juniper": {
					CanonicalName: "juniper.example.net", Signer: sshpolicy.SignerOffline,
					ComputerUse: &sshpolicy.ComputerUse{Owner: "jamie", User: "jamie"},
				}}}
			response.KnownHosts = policy.RenderComputerUseKnownHosts("jamie")
		}
		json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(server.Close)

	home := t.TempDir()
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	first, err := Ensure(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, "", digest)
	if err != nil {
		t.Fatal(err)
	}
	if first.Serial != "1" || first.PolicyDigest != digest || !strings.Contains(first.MaterializedPath, "ssh-infra-admin") {
		t.Fatalf("first observation = %+v", first)
	}
	devicePath := DevicePrivateKeyPath(home, "cabin-haos")
	deviceBefore, err := os.ReadFile(devicePath)
	if err != nil {
		t.Fatal(err)
	}
	infraPrivate, _ := os.ReadFile(PrivateKeyPath(home))
	if string(deviceBefore) == string(infraPrivate) {
		t.Fatal("appliance reused the fleet key")
	}
	config, _ := os.ReadFile(ConfigPath(home))
	deviceBlock := strings.Split(string(config), "\n\n")[0]
	if !strings.Contains(deviceBlock, "CertificateFile none") || !strings.Contains(deviceBlock, devicePath) || strings.Contains(deviceBlock, CertificatePath(home)) {
		t.Fatal("device uses the certificate credential")
	}
	if !strings.Contains(string(config), "CertificateFile "+CertificatePath(home)) {
		t.Fatal("fleet certificate missing")
	}
	if strings.Count(string(config), "IdentityAgent none") != 2 {
		t.Fatal("a generated SSH host block can consult an ambient agent")
	}
	computerUse, err := Ensure(t.Context(), server.Client(), server.URL, home, "hickory", "operator",
		contract.BindingSSHComputerUse, "jamie", digest)
	if err != nil {
		t.Fatal(err)
	}
	computerUseRoot := filepath.Join(home, ".config", "wepwawet", "bindings", contract.BindingSSHComputerUse)
	knownHosts, err := os.ReadFile(filepath.Join(computerUseRoot, "current", "known_hosts"))
	if err != nil || !strings.Contains(string(knownHosts), "@cert-authority juniper.example.net") {
		t.Fatalf("computer-use known_hosts=%q err=%v", knownHosts, err)
	}
	if strings.Contains(string(knownHosts), "Nostreka SSH Host CA 2026") {
		t.Fatalf("computer-use known_hosts retained the CA comment: %q", knownHosts)
	}
	computerUseConfig, err := os.ReadFile(filepath.Join(computerUseRoot, "current", "ssh_config"))
	if err != nil || !strings.Contains(string(computerUseConfig), "UserKnownHostsFile /home/jamie/.config/wepwawet/bindings/ssh-computer-use/current/known_hosts") ||
		!strings.Contains(string(computerUseConfig), "GlobalKnownHostsFile /dev/null") {
		t.Fatalf("computer-use ssh_config=%q err=%v", computerUseConfig, err)
	}
	if computerUse.MaterializedPath != computerUseRoot {
		t.Fatalf("computer-use materialized path=%q", computerUse.MaterializedPath)
	}
	if err := os.Chmod(computerUseRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveCertificate(home, contract.BindingSSHComputerUse); err == nil {
		t.Fatal("credential root with widened permissions was reported live")
	}
	if err := os.Chmod(computerUseRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	privateBefore, err := os.ReadFile(PrivateKeyPath(home))
	if err != nil {
		t.Fatal(err)
	}
	certBefore, err := os.ReadFile(CertificatePath(home))
	if err != nil {
		t.Fatal(err)
	}
	serial = 2
	renewed, err := RenewIfNeeded(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, "")
	if err != nil || !renewed {
		t.Fatalf("renewed=%t err=%v", renewed, err)
	}
	second, err := Observe(home)
	if err != nil || second.Serial != "2" || second.MaterializedPath != Root(home) {
		t.Fatalf("renewed observation=%+v err=%v", second, err)
	}
	// Interrupted root creation must not poison every later reconciliation.
	for _, name := range []string{".ssh-root-empty", ".ssh-root-partial"} {
		stage := filepath.Join(Root(home), "devices", name)
		if err := os.Mkdir(stage, 0700); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "partial") {
			if err := os.WriteFile(filepath.Join(stage, receiptName), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := pruneDeviceKeys(home, map[string]string{"cabin-haos": "cabin-haos.example.net"}); err != nil {
		t.Fatalf("interrupted root creation blocked reconciliation: %v", err)
	}
	deviceAfter, _ := os.ReadFile(devicePath)
	if string(deviceBefore) != string(deviceAfter) {
		t.Fatal("certificate renewal rotated the appliance key")
	}
	if info, _ := os.Stat(devicePath); info.Mode().Perm() != 0600 {
		t.Fatal("appliance private key is not private")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(devicePath), "id_ed25519.pub")); err != nil {
		t.Fatal(err)
	}
	privateAfter, _ := os.ReadFile(PrivateKeyPath(home))
	if string(privateAfter) != string(privateBefore) {
		t.Fatal("renewal replaced the executor-local private key")
	}

	// Catches: preparing or mistyping a replacement dropping the working
	// appliance credential before the operator has authorized its public key.
	oldDevice, err := DevicePublicKey(home, "cabin-haos")
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareDeviceKey(home, "cabin-haos")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := PrepareDeviceKey(home, "cabin-haos")
	if err != nil || retry != prepared {
		t.Fatal("prepare is not resumable")
	}
	stillSelected, _ := DevicePublicKey(home, "cabin-haos")
	if stillSelected != oldDevice || prepared.Fingerprint == oldDevice.Fingerprint {
		t.Fatal("prepare replaced current key or reused it")
	}
	if _, err := ActivateDeviceKey(home, "cabin-haos", oldDevice.Fingerprint+"wrong"); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	oldGeneration, _ := filepath.EvalSymlinks(filepath.Dir(devicePath))
	replaced, err := ActivateDeviceKey(home, "cabin-haos", prepared.Fingerprint)
	if err != nil || replaced != oldDevice {
		t.Fatalf("activation old public key=%+v err=%v", replaced, err)
	}
	// Reconstruct the pre-cleanup generation to simulate an interruption after
	// the selector swap but before private-key cleanup and CLI output.
	if err := os.Mkdir(oldGeneration, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldGeneration, "id_ed25519"), deviceBefore, 0600); err != nil {
		t.Fatal(err)
	}
	retried, err := ActivateDeviceKey(home, "cabin-haos", prepared.Fingerprint)
	if err != nil || retried != oldDevice {
		t.Fatal("activation retry lost predecessor public key")
	}
	if _, err := os.Stat(oldGeneration); !os.IsNotExist(err) {
		t.Fatal("retry left previous private generation")
	}
	var rotations sync.WaitGroup
	for i := 0; i < 2; i++ {
		rotations.Add(1)
		go func() {
			defer rotations.Done()
			got, err := ActivateDeviceKey(home, "cabin-haos", prepared.Fingerprint)
			if err != nil || got != oldDevice {
				t.Errorf("concurrent activation: %+v %v", got, err)
			}
		}()
	}
	rotations.Wait()
	selected, err := DevicePublicKey(home, "cabin-haos")
	if err != nil || selected != prepared {
		t.Fatal("prepared key was not selected")
	}
	if _, err := PrepareDeviceKey(home, "cedar"); err == nil {
		t.Fatal("created device key for certificate-only host")
	}
	if _, err := Observe(home); err != nil {
		t.Fatal(err)
	}

	// Catches: an appliance file-permission fault blocking renewal of the
	// independent fleet certificate until every infrastructure login expires.
	if err := os.Chmod(devicePath, 0644); err != nil {
		t.Fatal(err)
	}
	serial = 3
	if _, err := RenewIfNeeded(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, ""); err == nil {
		t.Fatal("device failure was hidden")
	}
	certificateOnly, err := ObserveCertificate(home, contract.BindingSSHInfraAdmin)
	if err != nil || certificateOnly.Serial != "3" {
		t.Fatalf("device fault blocked certificate renewal: %+v %v", certificateOnly, err)
	}
	if _, err := Observe(home); err == nil {
		t.Fatal("unhealthy device key reported healthy")
	}
	if err := os.Chmod(devicePath, 0600); err != nil {
		t.Fatal(err)
	}
	stable, _ := os.ReadFile(CertificatePath(home))
	fail = true
	if _, err := Ensure(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, "", digest); err == nil {
		t.Fatal("signer outage unexpectedly succeeded")
	}
	if after, _ := os.ReadFile(CertificatePath(home)); string(after) != string(stable) {
		t.Fatal("signer outage replaced the selected certificate")
	}
	fail, mismatch, serial = false, true, 3
	if _, err := Ensure(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, "", digest); err == nil {
		t.Fatal("mismatched CA unexpectedly succeeded")
	}
	if after, _ := os.ReadFile(CertificatePath(home)); string(after) != string(stable) {
		t.Fatal("CA mismatch replaced the selected certificate")
	}
	if string(certBefore) == string(stable) {
		t.Fatal("renewal did not replace the original certificate")
	}
	// Catches: a sleeping workstation never renewing its SSH credential after
	// the selected 24-hour certificate has already expired.
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(stable)
	if err != nil {
		t.Fatal(err)
	}
	current := parsed.(*ssh.Certificate)
	now := time.Now()
	expired := &ssh.Certificate{
		Key: current.Key, Serial: 99, CertType: ssh.UserCert,
		KeyId: current.KeyId, ValidPrincipals: current.ValidPrincipals,
		ValidAfter:  uint64(now.Add(-2 * time.Hour).Unix()),
		ValidBefore: uint64(now.Add(-time.Hour).Unix()),
		Permissions: current.Permissions,
	}
	if err := expired.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CertificatePath(home), ssh.MarshalAuthorizedKey(expired), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveCertificate(home, contract.BindingSSHInfraAdmin); err == nil {
		t.Fatal("expired certificate reported live")
	}
	fail, mismatch, serial = false, false, 4
	if renewed, err := RenewIfNeeded(t.Context(), server.Client(), server.URL, home, "hickory", "operator", contract.BindingSSHInfraAdmin, ""); err != nil || !renewed {
		t.Fatalf("expired certificate renewal: renewed=%t err=%v", renewed, err)
	}
	if recovered, err := ObserveCertificate(home, contract.BindingSSHInfraAdmin); err != nil || recovered.Serial != "4" {
		t.Fatalf("renewed certificate=%+v err=%v", recovered, err)
	}
	if err := Remove(home, contract.BindingSSHInfraAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Root(home)); !os.IsNotExist(err) {
		t.Fatalf("credential root remains after retirement: %v", err)
	}
}
