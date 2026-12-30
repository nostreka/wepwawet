package recovery

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// The workspace must be memory-backed, exactly as inside the image.
func testWorkspace(t *testing.T) *Workspace {
	t.Helper()
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("no /dev/shm on this machine")
	}
	root, err := os.MkdirTemp("/dev/shm", "wepwawet-recovery-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	activeSwapPath := filepath.Join(t.TempDir(), "swaps-active")
	if err := os.WriteFile(activeSwapPath, []byte("Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t8388604\t0\t-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := requireNoSwap(activeSwapPath); err == nil || !strings.Contains(err.Error(), "swap is active (/swapfile)") {
		t.Fatalf("active swap was not refused: %v", err)
	}
	noSwapPath := filepath.Join(t.TempDir(), "swaps-empty")
	if err := os.WriteFile(noSwapPath, []byte("Filename\tType\tSize\tUsed\tPriority\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, err := openWorkspace(root, noSwapPath)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

// Catches: a material that must be refused - a leftover placeholder, unsafe
// permissions, malformed content, a certificate/key mismatch, a break-glass
// credential that is the runtime one - being sealed anyway, real material
// being prepared without a preflight, and plaintext or a tampered candidate
// leaving through the export boundary.
func TestCeremonyRefusesBadMaterialAndPlaintextExport(t *testing.T) {
	ws := testWorkspace(t)
	capacity, err := ws.Capacity()
	if err != nil || capacity.TotalBytes == 0 || capacity.AvailableBytes == 0 || capacity.AvailableBytes > capacity.TotalBytes {
		t.Fatalf("workspace capacity is not usable: %+v, %v", capacity, err)
	}
	if _, err := ws.SealMaterial("root-ca"); err == nil || !strings.Contains(err.Error(), "no recovery identity") {
		t.Fatalf("sealing without an identity was not refused: %v", err)
	}
	if _, err := ws.GenerateIdentity(); err != nil {
		t.Fatal(err)
	}
	// Real material is not even prepared without a passing preflight naming
	// it: no material is typed before its prerequisites are known.
	if _, err := ws.PrepareMaterial("openbao-root-token", false); err == nil || !strings.Contains(err.Error(), "no preflight") {
		t.Fatalf("real material was prepared without a preflight: %v", err)
	}
	dir := ws.path(dirMaterial, "openbao-root-token")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a refused prepare left a material directory to fill")
	}
	// Placeholder left behind.
	if _, err := ws.PrepareMaterial("openbao-root-token", true); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "token"), []byte(placeholderMark+": token>>\n"), 0o600)
	if _, err := ws.SealMaterial("openbao-root-token"); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("a placeholder was sealed: %v", err)
	}
	// Malformed: a token with whitespace.
	os.WriteFile(filepath.Join(dir, "token"), []byte("hvs.has a space in it and is long enough\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "accessor"), []byte("accessor-1234\n"), 0o600)
	if _, err := ws.SealMaterial("openbao-root-token"); err == nil || !strings.Contains(err.Error(), "one line") {
		t.Fatalf("a malformed token was sealed: %v", err)
	}
	// Unsafe permissions.
	os.WriteFile(filepath.Join(dir, "token"), []byte("hvs.SYNTHETICabcdefghijklmnopqrstuvwxyz\n"), 0o600)
	os.Chmod(filepath.Join(dir, "token"), 0o644)
	if _, err := ws.SealMaterial("openbao-root-token"); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("a world-readable file was sealed: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("a refused seal destroyed the plaintext the operator must correct")
	}
	os.Chmod(filepath.Join(dir, "token"), 0o600)
	if _, err := ws.SealMaterial("openbao-root-token"); err != nil {
		t.Fatalf("valid synthetic material was refused: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("plaintext material survived sealing")
	}
	// Certificate/key mismatch: the certificate of one synthetic root CA with
	// the key and passphrase of another.
	if _, err := ws.PrepareMaterial("root-ca", true); err != nil {
		t.Fatal(err)
	}
	other, err := syntheticRootCA()
	if err != nil {
		t.Fatal(err)
	}
	caDir := ws.path(dirMaterial, "root-ca")
	os.WriteFile(filepath.Join(caDir, "certificate.pem"), other["certificate.pem"], 0o600)
	if _, err := ws.SealMaterial("root-ca"); err == nil || !strings.Contains(err.Error(), "not the private key of certificate.pem") {
		t.Fatalf("a certificate/key mismatch was sealed: %v", err)
	}
	if err := ws.DiscardMaterial("root-ca"); err != nil {
		t.Fatal(err)
	}
	// Two KMS envelopes of the same account are inconsistent as a set.
	if _, err := ws.PrepareMaterial("gcp-kms-runtime", true); err != nil {
		t.Fatal(err)
	}
	same, _ := os.ReadFile(ws.path(dirMaterial, "gcp-kms-runtime", "credential.json"))
	if _, err := ws.PrepareMaterial("gcp-kms-break-glass", true); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ws.path(dirMaterial, "gcp-kms-break-glass", "credential.json"), same, 0o600)
	for _, name := range []string{"root-ca", "openbao-recovery-share"} {
		if _, err := ws.PrepareMaterial(name, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"root-ca", "openbao-recovery-share", "gcp-kms-runtime", "gcp-kms-break-glass"} {
		if _, err := ws.SealMaterial(name); err != nil {
			t.Fatalf("sealing synthetic %s: %v", name, err)
		}
	}
	if _, err := ws.BuildCandidate(time.Now()); err == nil || !strings.Contains(err.Error(), "same service account") {
		t.Fatalf("a candidate with one KMS account for both envelopes was built: %v", err)
	}
	os.Remove(ws.path(dirEnvelopes, "gcp-kms-break-glass.age"))
	os.Remove(ws.path(dirEnvelopes, "gcp-kms-break-glass.age.json"))
	if _, err := ws.BuildCandidate(time.Now()); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("an incomplete candidate was built: %v", err)
	}
	if _, err := ws.PrepareMaterial("gcp-kms-break-glass", true); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.SealMaterial("gcp-kms-break-glass"); err != nil {
		t.Fatal(err)
	}
	candidate, err := ws.BuildCandidate(time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !candidate.Synthetic || candidate.Generation != "root-20260829T120000Z" || candidate.ActivationPhrase != ActivationPhrase(candidate.RootOfTrustSHA256) {
		t.Fatalf("unexpected candidate %+v", candidate)
	}
	manifest, err := target.ReadRootOfTrustSetWith(ws.path(dirCandidate), []string{fileCandidate})
	if err != nil || !manifest.Synthetic || len(manifest.Items) != 5 {
		t.Fatalf("the candidate is not a complete synthetic sealed set: %v", err)
	}
	// The export boundary: no plaintext type exists, the sheet cannot be
	// exported as a file, and a candidate holding a plaintext file is refused.
	for _, typ := range []string{"material", "identity", "sheet-inputs", "envelope"} {
		if _, err := ws.Send(typ, &bytes.Buffer{}); err == nil {
			t.Fatalf("plaintext type %s crossed the boundary", typ)
		}
	}
	var out bytes.Buffer
	if _, err := ws.Send("candidate", &out); err != nil {
		t.Fatalf("a valid candidate did not export: %v", err)
	}
	tampered := ws.path(dirCandidate, "root-ca-private.age")
	original, _ := os.ReadFile(tampered)
	os.WriteFile(tampered, []byte("-----BEGIN PRIVATE KEY-----\nplaintext\n"), 0o600)
	if _, err := ws.Send("candidate", &bytes.Buffer{}); err == nil {
		t.Fatal("a candidate holding plaintext was exported")
	}
	os.WriteFile(tampered, original, 0o600)
	os.WriteFile(ws.path(dirCandidate, "notes.txt"), []byte("stray"), 0o600)
	if _, err := ws.Send("candidate", &bytes.Buffer{}); err == nil {
		t.Fatal("a candidate with a stray file was exported")
	}
	os.Remove(ws.path(dirCandidate, "notes.txt"))
	// The sheet renders only from complete inputs and leaves once.
	if _, err := ws.PrepareSheet(false); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.RenderSheet(time.Now()); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("a sheet with placeholders rendered: %v", err)
	}
	ws.DiscardSheet()
	if _, err := ws.PrepareSheet(true); err != nil {
		t.Fatal(err)
	}
	inputBody, err := os.ReadFile(ws.path(dirSheet, fileSheetIn))
	if err != nil {
		t.Fatal(err)
	}
	var sheet SheetInputs
	if err := json.Unmarshal(inputBody, &sheet); err != nil {
		t.Fatal(err)
	}
	sheet.StorageBox.KnownHosts = append(sheet.StorageBox.KnownHosts,
		"[synthetic.invalid]:23 ssh-rsa "+base64.StdEncoding.EncodeToString(make([]byte, 512)))
	sheet.StorageBox.Password = strings.Repeat("storage-box-password", 8)
	sheet.B2.ApplicationKey = strings.Repeat("b2-application-key", 8)
	sheet.Image.Image = "wepwawet-recovery-amd64-" + strings.Repeat("a", 48) + ".qcow2.zst"
	sheet.Image.Locations = []string{"s3://nostreka-mnemosyne/recovery-image/" + sheet.Image.Image}
	sheet.GCPKMS.CryptoKey = "projects/" + strings.Repeat("long-project-name", 8) + "/cryptoKeys/recovery"
	inputBody, _ = json.MarshalIndent(sheet, "", "  ")
	if err := os.WriteFile(ws.path(dirSheet, fileSheetIn), append(inputBody, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	commands := knownHostsCommands(sheet.StorageBox.KnownHosts)
	for _, line := range commands {
		if len(line) > 100 {
			t.Fatalf("a known_hosts reconstruction line would be clipped in the PDF: %d characters", len(line))
		}
	}
	script := "KNOWN=" + shellQuote(knownHosts) + "\n" + strings.Join(commands, "\n")
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("known_hosts reconstruction failed: %v: %s", err, out)
	}
	if got, _ := os.ReadFile(knownHosts); string(got) != strings.Join(sheet.StorageBox.KnownHosts, "\n")+"\n" {
		t.Fatal("known_hosts reconstruction changed the authenticated lines")
	}
	identity, err := ws.LoadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range sheetLines(identity, candidate, sheet, time.Now()) {
		if len(line) > pdfMaxColumns {
			t.Fatalf("sheet line would be clipped in the PDF (%d columns): %q", len(line), line)
		}
	}
	if _, err := ws.RenderSheet(time.Now()); err != nil {
		t.Fatal(err)
	}
	var pdf bytes.Buffer
	if _, err := ws.Send("sheet", &pdf); err != nil || !bytes.HasPrefix(pdf.Bytes(), []byte("%PDF-1.4")) {
		t.Fatalf("the sheet did not stream as a PDF: %v", err)
	}
	for _, required := range []string{
		"do not scan the network",
		"--path=\"$SB_PATH\"",
		"--prefix=\"$B2_PREFIX\"",
		"--content-cache-size-limit-mb=256",
		"snapshot restore \"$ROOT\" \"$SEED\"",
		".state[]",
		".artifacts[]",
		".bootstrap[]",
		"sha256sum -c -",
	} {
		if !bytes.Contains(pdf.Bytes(), []byte(required)) {
			t.Fatalf("the sheet is not self-contained: missing %q", required)
		}
	}
	if bytes.Contains(pdf.Bytes(), []byte("ssh-keyscan")) {
		t.Fatal("the sheet bootstraps Storage Box trust from a live network scan")
	}
	if _, err := ws.Send("sheet", &bytes.Buffer{}); err == nil {
		t.Fatal("the sheet streamed twice")
	}
	// The exported candidate installs as a sealed input and is what
	// recovery-root registers.
	exported := t.TempDir()
	if err := untarFlat(&out, exported); err != nil {
		t.Fatal(err)
	}
	var described Candidate
	body, _ := os.ReadFile(filepath.Join(exported, fileCandidate))
	if err := json.Unmarshal(body, &described); err != nil || described.RootOfTrustSHA256 != candidate.RootOfTrustSHA256 {
		t.Fatalf("the exported candidate description differs: %v", err)
	}
	input := filepath.Join(t.TempDir(), "root-of-trust")
	if _, err := target.InstallRootOfTrust(input, exported); err != nil {
		t.Fatalf("the candidate did not install as the sealed input: %v", err)
	}
	if _, err := target.ReadRootOfTrustSet(input); err != nil {
		t.Fatal(err)
	}
}
