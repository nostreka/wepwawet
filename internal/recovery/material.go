package recovery

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/youmark/pkcs8"
)

// placeholderMark is what `material prepare` writes into every typed file.
// Sealing refuses any file that still carries it.
const placeholderMark = "<<REPLACE"

// MaterialType describes one of the five fundamental items: the envelope it
// becomes, the typed plaintext files the operator supplies, and the validator
// that proves them before anything is sealed.
type MaterialType struct {
	Name      string // openbao-root-token
	Envelope  string // openbao-root-token.age
	Type      string // the root-of-trust item type
	Files     []MaterialFile
	validate  func(files map[string][]byte) (map[string]string, error)
	synthetic func() (map[string][]byte, error)
	// verify proves real material against its live authority before it is
	// sealed, and may add public metadata about what it proved. Nil when
	// validation already proves everything there is to prove.
	verify func(ctx context.Context, w *Workspace, record preflightRecord, files map[string][]byte, metadata map[string]string) error
}

// MaterialFile is one typed plaintext file and its placeholder guidance.
type MaterialFile struct {
	Name string
	Help string
}

// runtimeEnvelope is named on its own because the break-glass verification
// looks up the runtime account it repairs.
const runtimeEnvelope = "gcp-kms-runtime.age"

// MaterialTypes is the fixed set, in root-of-trust manifest order.
var MaterialTypes = []MaterialType{
	{
		Name: "root-ca", Envelope: "root-ca-private.age", Type: "root-ca",
		Files: []MaterialFile{
			{"certificate.pem", "the Nostreka Root CA certificate (PEM CERTIFICATE)"},
			{"encrypted-key.pem", "its private key as an encrypted PKCS#8 PEM (ENCRYPTED PRIVATE KEY)"},
			{"passphrase", "the passphrase that unwraps encrypted-key.pem, one line"},
		},
		validate: validateRootCA, synthetic: syntheticRootCA,
	},
	{
		Name: "openbao-root-token", Envelope: "openbao-root-token.age", Type: "openbao-root-token",
		Files: []MaterialFile{
			{"token", "the dedicated dormant recovery root token, one line"},
			{"accessor", "that token's accessor, one line (public metadata)"},
		},
		validate: validateOpenBaoToken, synthetic: syntheticOpenBaoToken, verify: verifyOpenBaoRootToken,
	},
	{
		Name: "openbao-recovery-share", Envelope: "openbao-recovery.age", Type: "openbao-recovery-share",
		Files: []MaterialFile{
			{"share", "the OpenBao recovery share exactly as OpenBao printed it (base64 or hex), one line"},
		},
		validate: validateRecoveryShare, synthetic: syntheticRecoveryShare, verify: verifyRecoveryShare,
	},
	{
		Name: "gcp-kms-runtime", Envelope: runtimeEnvelope, Type: "gcp-kms-runtime",
		Files: []MaterialFile{
			{"credential.json", "the OpenBao seal service-account key JSON exactly as GCP issued it"},
		},
		validate: validateServiceAccount, synthetic: syntheticServiceAccount, verify: verifyRuntimeCredential,
	},
	{
		Name: "gcp-kms-break-glass", Envelope: "gcp-kms-break-glass.age", Type: "gcp-kms-break-glass",
		Files: []MaterialFile{
			{"credential.json", "the separate offline KMS repair service-account key JSON exactly as GCP issued it"},
		},
		validate: validateServiceAccount, synthetic: syntheticServiceAccount, verify: verifyBreakGlassCredential,
	},
}

// MaterialTypeByName resolves one type or lists the valid names.
func MaterialTypeByName(name string) (MaterialType, error) {
	for _, typ := range MaterialTypes {
		if typ.Name == name {
			return typ, nil
		}
	}
	names := make([]string, 0, len(MaterialTypes))
	for _, typ := range MaterialTypes {
		names = append(names, typ.Name)
	}
	return MaterialType{}, fmt.Errorf("unknown material %q; the five materials are %s", name, strings.Join(names, ", "))
}

// PrepareMaterial creates the documented material directory with typed
// placeholder files, or with generated synthetic content when synthetic is
// set. It refuses a directory that already exists so a half-edited set is
// never silently reset, and real material without a passing preflight that
// named it, so no fundamental material is typed before its prerequisites are
// known to exist.
func (w *Workspace) PrepareMaterial(name string, synthetic bool) (string, error) {
	typ, err := MaterialTypeByName(name)
	if err != nil {
		return "", err
	}
	if !synthetic {
		if _, err := w.preflightFor(name); err != nil {
			return "", err
		}
	}
	if _, err := w.ensureDir(dirMaterial); err != nil {
		return "", err
	}
	dir := w.path(dirMaterial, name)
	if _, err := os.Lstat(dir); err == nil {
		return "", fmt.Errorf("%s already exists; seal or discard it first", dir)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	contents := map[string][]byte{}
	if synthetic {
		if contents, err = typ.synthetic(); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, ".synthetic"), []byte("synthetic\n"), 0o600); err != nil {
			return "", err
		}
	}
	for _, file := range typ.Files {
		body := contents[file.Name]
		if body == nil {
			body = []byte(placeholderMark + ": " + file.Help + ">>\n")
		}
		if err := os.WriteFile(filepath.Join(dir, file.Name), body, 0o600); err != nil {
			return "", err
		}
	}
	readme := "wepwawet recovery material: " + name + "\n\nReplace every file's placeholder with the real value, keep mode 0600,\n" +
		"then run: wepwawet recovery material seal " + name + "\n\n"
	for _, file := range typ.Files {
		readme += "  " + file.Name + " - " + file.Help + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte(readme), 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

// readMaterial proves the directory is exactly the typed files at safe
// permissions, free of placeholders, and returns their contents.
func readMaterial(typ MaterialType, dir string) (map[string][]byte, bool, error) {
	if err := requirePrivateDir(dir); err != nil {
		return nil, false, fmt.Errorf("unsafe material directory: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	expected := map[string]bool{"README": true, ".synthetic": true}
	for _, file := range typ.Files {
		expected[file.Name] = true
	}
	synthetic := false
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, false, fmt.Errorf("unexpected file %s in material directory", entry.Name())
		}
		if entry.Name() == ".synthetic" {
			synthetic = true
		}
	}
	files := map[string][]byte{}
	for _, file := range typ.Files {
		path := filepath.Join(dir, file.Name)
		if err := requirePrivateFile(path); err != nil {
			return nil, false, fmt.Errorf("unsafe material file %s: %w", file.Name, err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, false, err
		}
		if bytes.Contains(body, []byte(placeholderMark)) {
			return nil, false, fmt.Errorf("%s still holds its placeholder", file.Name)
		}
		files[file.Name] = body
	}
	return files, synthetic, nil
}

// --- validators -----------------------------------------------------------

var oneLine = regexp.MustCompile(`^[!-~]+$`)

func line(files map[string][]byte, name string) (string, error) {
	value := strings.TrimRight(string(files[name]), "\r\n")
	if value == "" || strings.ContainsAny(value, "\r\n") || !oneLine.MatchString(value) {
		return "", fmt.Errorf("%s must be exactly one line of printable non-space characters", name)
	}
	return value, nil
}

func validateRootCA(files map[string][]byte) (map[string]string, error) {
	block, rest := pem.Decode(files["certificate.pem"])
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("certificate.pem is not exactly one PEM CERTIFICATE")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("certificate.pem does not parse as a certificate")
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("certificate.pem is not a CA certificate with keyCertSign")
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return nil, errors.New("certificate.pem is not self-signed: the root CA signs itself")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, errors.New("certificate.pem does not verify its own signature")
	}
	keyBlock, rest := pem.Decode(files["encrypted-key.pem"])
	if keyBlock == nil || keyBlock.Type != "ENCRYPTED PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("encrypted-key.pem is not exactly one encrypted PKCS#8 PEM block")
	}
	passphrase, err := line(files, "passphrase")
	if err != nil {
		return nil, err
	}
	key, err := pkcs8.ParsePKCS8PrivateKey(keyBlock.Bytes, []byte(passphrase))
	if err != nil {
		return nil, errors.New("encrypted-key.pem does not unwrap with the passphrase")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("encrypted-key.pem is not a signing key")
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return nil, errors.New("encrypted-key.pem is not the private key of certificate.pem")
	}
	sum := sha256.Sum256(cert.Raw)
	return map[string]string{
		"subject":     cert.Subject.String(),
		"not_after":   cert.NotAfter.UTC().Format("2006-01-02"),
		"fingerprint": "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch key := a.(type) {
	case *ecdsa.PublicKey:
		other, ok := b.(*ecdsa.PublicKey)
		return ok && key.Equal(other)
	case *rsa.PublicKey:
		other, ok := b.(*rsa.PublicKey)
		return ok && key.Equal(other)
	case ed25519.PublicKey:
		other, ok := b.(ed25519.PublicKey)
		return ok && key.Equal(other)
	}
	return false
}

func validateOpenBaoToken(files map[string][]byte) (map[string]string, error) {
	token, err := line(files, "token")
	if err != nil {
		return nil, err
	}
	if len(token) < 24 {
		return nil, errors.New("token is too short to be an OpenBao service token")
	}
	accessor, err := line(files, "accessor")
	if err != nil {
		return nil, err
	}
	if accessor == token {
		return nil, errors.New("accessor must not be the token itself")
	}
	return map[string]string{"accessor": accessor}, nil
}

func validateRecoveryShare(files map[string][]byte) (map[string]string, error) {
	share, err := line(files, "share")
	if err != nil {
		return nil, err
	}
	var decoded []byte
	if decoded, err = base64.StdEncoding.DecodeString(share); err != nil {
		if decoded, err = hex.DecodeString(share); err != nil {
			return nil, errors.New("share is neither base64 nor hex")
		}
	}
	if len(decoded) < 32 {
		return nil, errors.New("share decodes to fewer than 32 bytes")
	}
	return map[string]string{}, nil
}

type serviceAccountKey struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
}

func validateServiceAccount(files map[string][]byte) (map[string]string, error) {
	var key serviceAccountKey
	if err := json.Unmarshal(files["credential.json"], &key); err != nil {
		return nil, errors.New("credential.json is not JSON")
	}
	if key.Type != "service_account" || key.ProjectID == "" || key.PrivateKeyID == "" || key.ClientEmail == "" {
		return nil, errors.New("credential.json is not a GCP service-account key (type, project_id, private_key_id, client_email)")
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return nil, errors.New("credential.json private_key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("credential.json private_key does not parse")
	}
	if _, ok := parsed.(*rsa.PrivateKey); !ok {
		return nil, errors.New("credential.json private_key is not the RSA key GCP issues")
	}
	return map[string]string{
		"project_id": key.ProjectID, "client_email": key.ClientEmail, "private_key_id": key.PrivateKeyID,
	}, nil
}

// checkCandidateConsistency refuses type-specific inconsistencies that span
// items: the two KMS credentials must be different accounts, and a
// break-glass credential proved against a runtime account repairs exactly
// the runtime account the candidate carries.
func checkCandidateConsistency(items map[string]map[string]string) error {
	runtime, breakGlass := items["gcp-kms-runtime"], items["gcp-kms-break-glass"]
	if runtime == nil || breakGlass == nil {
		return nil
	}
	if runtime["client_email"] == breakGlass["client_email"] {
		return errors.New("gcp-kms-runtime and gcp-kms-break-glass are the same service account; the break-glass credential must be separate")
	}
	if repaired := breakGlass["runtime_account"]; repaired != "" && repaired != runtime["client_email"] {
		return fmt.Errorf("gcp-kms-break-glass was proved against runtime account %s, but the candidate's runtime account is %s; seal gcp-kms-break-glass again", repaired, runtime["client_email"])
	}
	return nil
}

// sortedNames is the deterministic tar order of a material set.
func sortedNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
