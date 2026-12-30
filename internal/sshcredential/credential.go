// Package sshcredential owns the executor-local ssh-infra-admin key and
// certificate. Only public requests and value-free observations leave it.
package sshcredential

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/crypto/ssh"
)

const (
	receiptName = ".wepwawet-ssh-credential.json"
	renewWindow = 6 * time.Hour
	maxTTL      = 24*time.Hour + 5*time.Minute
)

type receipt struct {
	Binding          string            `json:"binding"`
	Owner            string            `json:"owner,omitempty"`
	PolicyDigest     string            `json:"policy_digest,omitempty"`
	ConfigSHA256     string            `json:"config_sha256,omitempty"`
	KnownHostsSHA256 string            `json:"known_hosts_sha256,omitempty"`
	DeviceHosts      map[string]string `json:"device_hosts,omitempty"`
}

type SignRequest struct {
	PublicKey    string `json:"public_key"`
	Binding      string `json:"binding"`
	Owner        string `json:"owner,omitempty"`
	PolicyDigest string `json:"policy_digest"`
}

type SignResponse struct {
	SignedKey    string            `json:"signed_key"`
	CAPublicKey  string            `json:"ca_public_key"`
	PolicyDigest string            `json:"policy_digest"`
	ClientConfig string            `json:"client_config"`
	ClientRoot   string            `json:"client_root,omitempty"`
	KnownHosts   string            `json:"known_hosts,omitempty"`
	DeviceHosts  map[string]string `json:"device_hosts,omitempty"`
}

func Root(home string) string {
	return filepath.Join(home, ".config", "wepwawet", "bindings", contract.BindingSSHInfraAdmin)
}

func bindingRoot(home, binding string) string {
	return filepath.Join(home, ".config", "wepwawet", "bindings", binding)
}

func PrivateKeyPath(home string) string { return filepath.Join(Root(home), "id_ed25519") }
func CertificatePath(home string) string {
	return filepath.Join(Root(home), "current", "id_ed25519-cert.pub")
}
func CAPublicKeyPath(home string) string {
	return filepath.Join(Root(home), "current", "agent-ca.pub")
}
func ConfigPath(home string) string { return filepath.Join(Root(home), "current", "ssh_config") }

// Ensure prepares a local key if needed, requests a certificate, validates the
// complete public result, and only then atomically replaces selected material.
func Ensure(ctx context.Context, client *http.Client, api, home, targetID, executorID, binding, owner, policyDigest string) (store.SSHCredentialObservation, error) {
	root := bindingRoot(home, binding)
	if err := ensureRoot(root, binding); err != nil {
		return store.SSHCredentialObservation{}, err
	}
	private, public, err := ensureKey(root)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	reqBody, err := json.Marshal(SignRequest{PublicKey: string(ssh.MarshalAuthorizedKey(public)), Binding: binding, Owner: owner, PolicyDigest: policyDigest})
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(api, "/")+"/api/v1/sign-ssh-user", bytes.NewReader(reqBody))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return store.SSHCredentialObservation{}, fmt.Errorf("SSH certificate sign: HTTP %d", resp.StatusCode)
	}
	var signed SignResponse
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&signed); err != nil {
		return store.SSHCredentialObservation{}, err
	}
	observation, err := validate(signed, private, public, targetID, executorID, binding, owner, policyDigest, time.Now(), false)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	// A damaged appliance credential must not prevent renewal of the fleet
	// certificate. Report its materialization failure after selecting the valid
	// certificate; the executor renews from certificate-only observations.
	var deviceErr error
	if binding == contract.BindingSSHInfraAdmin {
		deviceErr = ensureDeviceKeys(home, signed.DeviceHosts)
	}
	clientRoot := signed.ClientRoot
	if clientRoot == "" {
		clientRoot = root
	}
	knownHostsPath := ""
	if hasOwnHostTrust(binding) {
		if err := validateKnownHosts(signed.KnownHosts); err != nil {
			return store.SSHCredentialObservation{}, err
		}
		knownHostsPath = filepath.Join(clientRoot, "current", "known_hosts")
	}
	config := credentialConfig(signed.ClientConfig, clientRoot, knownHostsPath, signed.PolicyDigest, signed.DeviceHosts)
	if err := selectGeneration(root, binding, owner, observation.Serial, signed, config); err != nil {
		return store.SSHCredentialObservation{}, err
	}
	if deviceErr != nil {
		return store.SSHCredentialObservation{}, deviceErr
	}
	if binding == contract.BindingSSHInfraAdmin {
		if err := pruneDeviceKeys(home, signed.DeviceHosts); err != nil {
			return store.SSHCredentialObservation{}, err
		}
	}
	observation.MaterializedPath = root
	return observation, nil
}

// RenewIfNeeded replaces certificates inside their six-hour renewal window.
// The executor retries on its SSH credential cadence; a failed request leaves
// the selected key, certificate, CA and config untouched.
func RenewIfNeeded(ctx context.Context, client *http.Client, api, home, targetID, executorID, binding, owner string) (bool, error) {
	observed, err := observeCertificate(home, binding, true)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	before, err := time.Parse(time.RFC3339, observed.ValidBefore)
	if err != nil {
		return false, err
	}
	if time.Now().Add(renewWindow).Before(before) {
		return false, nil
	}
	if binding == contract.BindingSSHPersonal || binding == contract.BindingSSHComputerUse {
		selected, err := selectedReceipt(bindingRoot(home, binding))
		if err != nil {
			return false, err
		}
		owner = selected.Owner
	}
	_, err = Ensure(ctx, client, api, home, targetID, executorID, binding, owner, observed.PolicyDigest)
	return err == nil, err
}

func Observe(home string) (store.SSHCredentialObservation, error) {
	observed, err := ObserveCertificate(home, contract.BindingSSHInfraAdmin)
	if err != nil {
		return observed, err
	}
	devices, err := selectedDevices(home)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	if err := observeDeviceKeys(home, devices); err != nil {
		return store.SSHCredentialObservation{}, err
	}
	return observed, nil
}

// ObserveCertificate isolates fleet certificate renewal from device faults.
func ObserveCertificate(home, binding string) (store.SSHCredentialObservation, error) {
	return observeCertificate(home, binding, false)
}

func observeCertificate(home, binding string, allowExpired bool) (store.SSHCredentialObservation, error) {
	root := bindingRoot(home, binding)
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm() != 0o700 {
		return store.SSHCredentialObservation{}, fmt.Errorf("SSH credential root %s has unexpected type or mode", root)
	}
	for path, mode := range map[string]os.FileMode{
		filepath.Join(root, "id_ed25519"): 0o600, filepath.Join(root, "current", "id_ed25519-cert.pub"): 0o644,
		filepath.Join(root, "current", "agent-ca.pub"): 0o644, filepath.Join(root, "current", "ssh_config"): 0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			return store.SSHCredentialObservation{}, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			return store.SSHCredentialObservation{}, fmt.Errorf("SSH credential path %s has unexpected type or mode", path)
		}
	}
	privateRaw, err := os.ReadFile(filepath.Join(root, "id_ed25519"))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	private, err := ssh.ParseRawPrivateKey(privateRaw)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	public, err := publicOf(private)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	signedKey, err := os.ReadFile(filepath.Join(root, "current", "id_ed25519-cert.pub"))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	caKey, err := os.ReadFile(filepath.Join(root, "current", "agent-ca.pub"))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	configPath := filepath.Join(root, "current", "ssh_config")
	config, err := os.ReadFile(configPath)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	digest := configDigest(string(config))
	knownHosts := ""
	if hasOwnHostTrust(binding) {
		knownHostsPath := filepath.Join(root, "current", "known_hosts")
		info, err := os.Lstat(knownHostsPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
			return store.SSHCredentialObservation{}, errors.New("SSH credential Host CA trust is unavailable")
		}
		body, err := os.ReadFile(knownHostsPath)
		if err != nil {
			return store.SSHCredentialObservation{}, err
		}
		knownHosts = string(body)
		if err := validateKnownHosts(knownHosts); err != nil {
			return store.SSHCredentialObservation{}, err
		}
	}
	selected, err := selectedReceipt(root)
	if err != nil ||
		selected.Binding != binding || selected.PolicyDigest != digest ||
		selected.ConfigSHA256 != sha256Hex(string(config)) {
		return store.SSHCredentialObservation{}, errors.New("SSH credential selection receipt does not match local material")
	}
	if hasOwnHostTrust(binding) && selected.KnownHostsSHA256 != sha256Hex(knownHosts) {
		return store.SSHCredentialObservation{}, errors.New("SSH credential Host CA trust does not match its receipt")
	}
	owner := ""
	if binding == contract.BindingSSHComputerUse || binding == contract.BindingSSHPersonal {
		owner = selected.Owner
	}
	observation, err := validate(SignResponse{SignedKey: string(signedKey), CAPublicKey: string(caKey), PolicyDigest: digest},
		private, public, "", "", binding, owner, digest, time.Now(), allowExpired)
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	observation.MaterializedPath = root
	return observation, nil
}

func selectedReceipt(root string) (receipt, error) {
	var selected receipt
	body, err := os.ReadFile(filepath.Join(root, "current", receiptName))
	if err != nil {
		return receipt{}, err
	}
	err = json.Unmarshal(body, &selected)
	return selected, err
}

// hasOwnHostTrust reports the profiles that carry their own Host CA file, so
// they never fall back to the host keys the account happens to know.
func hasOwnHostTrust(binding string) bool {
	return binding == contract.BindingSSHComputerUse || binding == contract.BindingSSHPersonal
}

func Remove(home, binding string) error {
	root := bindingRoot(home, binding)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := ensureRoot(root, binding); err != nil {
		return err
	}
	allowed := map[string]bool{receiptName: true, "id_ed25519": true, "id_ed25519.pub": true,
		"current": true, "generations": true, "devices": true, ".device-key.lock": true}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return fmt.Errorf("refusing to remove SSH credential with unmanaged path %s", entry.Name())
		}
	}
	return os.RemoveAll(root)
}

func ensureRoot(root, binding string) error {
	if info, err := os.Lstat(root); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged SSH credential root %s", root)
		}
		var got receipt
		body, readErr := os.ReadFile(filepath.Join(root, receiptName))
		if readErr != nil || json.Unmarshal(body, &got) != nil || got.Binding != binding {
			return fmt.Errorf("refusing unmanaged SSH credential root %s", root)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(root), ".ssh-root-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	body, _ := json.Marshal(receipt{Binding: binding})
	if err := os.WriteFile(filepath.Join(stage, receiptName), append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(stage, root); err != nil {
		if _, exists := os.Lstat(root); exists == nil {
			return ensureRoot(root, binding)
		}
		return err
	}
	return nil
}

type generationFile struct {
	name string
	body []byte
	mode os.FileMode
}

func selectGeneration(root, binding, owner, serial string, signed SignResponse, config string) error {
	if serial == "" || strings.Trim(serial, "0123456789abcdef") != "" {
		return errors.New("SSH certificate serial is not a safe generation name")
	}
	generations := filepath.Join(root, "generations")
	if err := ensureDirectory(generations); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(generations, ".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	files := []generationFile{
		{name: "id_ed25519-cert.pub", body: []byte(strings.TrimSpace(signed.SignedKey) + "\n"), mode: 0o644},
		{name: "agent-ca.pub", body: []byte(strings.TrimSpace(signed.CAPublicKey) + "\n"), mode: 0o644},
		{name: "ssh_config", body: []byte(config), mode: 0o600},
	}
	if signed.KnownHosts != "" {
		files = append(files, generationFile{name: "known_hosts", body: []byte(signed.KnownHosts), mode: 0o644})
	}
	for _, file := range files {
		if err := atomicWrite(filepath.Join(stage, file.name), file.body, file.mode); err != nil {
			return err
		}
	}
	selected := receipt{Binding: binding, Owner: owner, PolicyDigest: signed.PolicyDigest,
		ConfigSHA256: sha256Hex(config), DeviceHosts: signed.DeviceHosts}
	if signed.KnownHosts != "" {
		selected.KnownHostsSHA256 = sha256Hex(signed.KnownHosts)
	}
	receiptBody, _ := json.Marshal(selected)
	if err := os.WriteFile(filepath.Join(stage, receiptName), append(receiptBody, '\n'), 0o600); err != nil {
		return err
	}
	target := filepath.Join(generations, serial)
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(stage, target); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if err := generationMatches(target, files, receiptBody); err != nil {
		return err
	}
	selector := filepath.Join(root, "current")
	if info, err := os.Lstat(selector); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("refusing to replace unmanaged SSH credential selector %s", selector)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stagedSelector := selector + ".selecting"
	_ = os.Remove(stagedSelector)
	if err := os.Symlink(filepath.Join("generations", serial), stagedSelector); err != nil {
		return err
	}
	if err := os.Rename(stagedSelector, selector); err != nil {
		_ = os.Remove(stagedSelector)
		return err
	}
	entries, err := os.ReadDir(generations)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != serial && !strings.HasPrefix(entry.Name(), ".") {
			if err := os.RemoveAll(filepath.Join(generations, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func generationMatches(target string, files []generationFile, receiptBody []byte) error {
	info, err := os.Lstat(target)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return errors.New("existing SSH credential generation is not a managed directory")
	}
	for _, file := range files {
		body, err := os.ReadFile(filepath.Join(target, file.name))
		info, statErr := os.Lstat(filepath.Join(target, file.name))
		if err != nil || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != file.mode ||
			!bytes.Equal(body, file.body) {
			return errors.New("existing SSH credential generation differs from signer response")
		}
	}
	body, err := os.ReadFile(filepath.Join(target, receiptName))
	receiptInfo, statErr := os.Lstat(filepath.Join(target, receiptName))
	if err != nil || statErr != nil || !receiptInfo.Mode().IsRegular() || receiptInfo.Mode().Perm() != 0o600 ||
		!bytes.Equal(bytes.TrimSpace(body), receiptBody) {
		return errors.New("existing SSH credential generation has a different receipt")
	}
	return nil
}

func ensureDirectory(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged SSH credential directory %s", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Mkdir(path, 0o700)
}

func sha256Hex(body string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) }

func ensureKey(root string) (any, ssh.PublicKey, error) {
	path := filepath.Join(root, "id_ed25519")
	if raw, err := os.ReadFile(path); err == nil {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return nil, nil, errors.New("SSH credential private key is not a managed mode-0600 file")
		}
		private, err := ssh.ParseRawPrivateKey(raw)
		if err != nil {
			return nil, nil, err
		}
		public, err := publicOf(private)
		if err != nil {
			return nil, nil, err
		}
		publicPath := path + ".pub"
		publicBody := ssh.MarshalAuthorizedKey(public)
		if existing, readErr := os.ReadFile(publicPath); errors.Is(readErr, os.ErrNotExist) {
			if err := atomicWrite(publicPath, publicBody, 0o644); err != nil {
				return nil, nil, err
			}
		} else if readErr != nil || !bytes.Equal(existing, publicBody) {
			return nil, nil, errors.New("SSH credential public key does not match its private key")
		} else if info, statErr := os.Lstat(publicPath); statErr != nil ||
			!info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
			return nil, nil, errors.New("SSH credential public key is not a managed mode-0644 file")
		}
		return private, public, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	publicRaw, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, "wepwawet ssh-infra-admin")
	if err != nil {
		return nil, nil, err
	}
	public, err := ssh.NewPublicKey(publicRaw)
	if err != nil {
		return nil, nil, err
	}
	if err := atomicWrite(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, nil, err
	}
	if err := atomicWrite(path+".pub", ssh.MarshalAuthorizedKey(public), 0o644); err != nil {
		return nil, nil, err
	}
	return private, public, nil
}

func publicOf(private any) (ssh.PublicKey, error) {
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, err
	}
	return signer.PublicKey(), nil
}

func validate(response SignResponse, private any, public ssh.PublicKey, targetID, executorID, binding, owner, digest string, now time.Time, allowExpired bool) (store.SSHCredentialObservation, error) {
	if response.PolicyDigest != digest || strings.TrimSpace(response.SignedKey) == "" || strings.TrimSpace(response.CAPublicKey) == "" {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate response does not match requested policy")
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(response.SignedKey))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return store.SSHCredentialObservation{}, errors.New("SSH signer returned a non-user certificate")
	}
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(response.CAPublicKey))
	if err != nil {
		return store.SSHCredentialObservation{}, err
	}
	if !bytes.Equal(cert.SignatureKey.Marshal(), ca.Marshal()) || !bytes.Equal(cert.Key.Marshal(), public.Marshal()) {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate CA or public key does not match")
	}
	if private == nil {
		return store.SSHCredentialObservation{}, errors.New("SSH private key is unavailable")
	}
	principal := "nostreka-infra-admin"
	wantedExtensions := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
	permissions := "permit-port-forwarding,permit-pty"
	if binding == contract.BindingSSHComputerUse && contract.ValidIdent(owner) == nil {
		principal = "nostreka-computer-use-" + owner
		wantedExtensions = map[string]string{}
		permissions = "restricted"
	} else if binding == contract.BindingSSHPersonal && contract.ValidIdent(owner) == nil {
		principal = contract.PersonalSSHPrincipal(owner, cert.KeyId)
		wantedExtensions = map[string]string{"permit-pty": ""}
		permissions = "permit-pty"
	} else if binding != contract.BindingSSHInfraAdmin || owner != "" {
		return store.SSHCredentialObservation{}, errors.New("unsupported SSH credential profile")
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != principal {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate has the wrong principal")
	}
	if targetID != "" && cert.KeyId != executorID+"@"+targetID {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate has the wrong audit identity")
	}
	if len(cert.Permissions.CriticalOptions) != 0 || !reflect.DeepEqual(cert.Permissions.Extensions, wantedExtensions) {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate has unexpected permissions")
	}
	validAfter := time.Unix(int64(cert.ValidAfter), 0).UTC()
	validBefore := time.Unix(int64(cert.ValidBefore), 0).UTC()
	if validBefore.Sub(validAfter) > maxTTL || now.Before(validAfter) || (!allowExpired && !now.Before(validBefore)) {
		return store.SSHCredentialObservation{}, errors.New("SSH certificate validity is not acceptable")
	}
	checkTime := now
	if allowExpired && !now.Before(validBefore) {
		checkTime = validAfter
	}
	checker := ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool {
		return bytes.Equal(key.Marshal(), ca.Marshal())
	}, Clock: func() time.Time { return checkTime }}
	if err := checker.CheckCert(principal, cert); err != nil {
		return store.SSHCredentialObservation{}, err
	}
	return store.SSHCredentialObservation{
		Binding: binding, PolicyDigest: digest,
		KeyFingerprint: ssh.FingerprintSHA256(public), CAFingerprint: ssh.FingerprintSHA256(ca),
		Serial: fmt.Sprintf("%x", cert.Serial), KeyID: cert.KeyId,
		Principal: cert.ValidPrincipals[0], Permissions: permissions,
		ValidAfter:  validAfter.Format(time.RFC3339),
		ValidBefore: validBefore.Format(time.RFC3339), MaterializedPath: "",
	}, nil
}

func credentialConfig(policy, root, knownHosts, digest string, devices map[string]string) string {
	identity := filepath.Join(root, "id_ed25519")
	certificate := filepath.Join(root, "current", "id_ed25519-cert.pub")
	var out strings.Builder
	for _, block := range strings.Split(strings.TrimSpace(policy), "\n\n") {
		if strings.TrimSpace(block) == "" {
			continue
		}
		identity, certificate := identity, certificate
		for id, canonical := range devices {
			if strings.Contains("\n"+block+"\n", "\n  HostKeyAlias "+canonical+"\n") {
				identity, certificate = filepath.Join(root, "devices", id, "current", "id_ed25519"), "none"
			}
		}
		out.WriteString(block)
		out.WriteString("\n  IdentityFile ")
		out.WriteString(identity)
		out.WriteString("\n  CertificateFile ")
		out.WriteString(certificate)
		out.WriteString("\n  IdentitiesOnly yes\n")
		out.WriteString("  IdentityAgent none\n")
		if knownHosts != "" {
			out.WriteString("  UserKnownHostsFile ")
			out.WriteString(knownHosts)
			out.WriteString("\n  GlobalKnownHostsFile /dev/null\n")
		}
		out.WriteByte('\n')
	}
	out.WriteString("# policy-digest: ")
	out.WriteString(digest)
	out.WriteByte('\n')
	return out.String()
}

func validateKnownHosts(body string) error {
	if strings.TrimSpace(body) == "" {
		return errors.New("SSH credential has no Host CA trust")
	}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || marker != "cert-authority" || len(hosts) == 0 || key == nil {
			return errors.New("SSH credential has invalid Host CA trust")
		}
		if _, certificate := key.(*ssh.Certificate); certificate {
			return errors.New("SSH credential Host CA trust contains a certificate")
		}
	}
	return nil
}

func configDigest(config string) string {
	for _, line := range strings.Split(config, "\n") {
		if value, ok := strings.CutPrefix(line, "# policy-digest: "); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func atomicWrite(path string, body []byte, mode os.FileMode) error {
	stage, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".writing-")
	if err != nil {
		return err
	}
	name := stage.Name()
	defer os.Remove(name)
	if err := stage.Chmod(mode); err != nil {
		stage.Close()
		return err
	}
	if _, err := stage.Write(body); err != nil {
		stage.Close()
		return err
	}
	if err := stage.Sync(); err != nil {
		stage.Close()
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
