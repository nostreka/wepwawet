package recovery

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// SheetInputs is everything the sheet prints besides what the session
// already holds (identity, candidate). The operator fills it in nvim exactly
// like a material; `sheet render` refuses placeholders.
type SheetInputs struct {
	StorageBox struct {
		Host       string   `json:"host"`
		User       string   `json:"user"`
		Password   string   `json:"password"`
		Path       string   `json:"path"`
		KnownHosts []string `json:"known_hosts"`
	} `json:"storage_box"`
	B2 struct {
		Endpoint       string `json:"endpoint"`
		Region         string `json:"region"`
		Bucket         string `json:"bucket"`
		Prefix         string `json:"prefix"`
		KeyID          string `json:"key_id"`
		ApplicationKey string `json:"application_key"`
	} `json:"b2"`
	KopiaPassphrase string        `json:"kopia_passphrase"`
	KopiaVersion    string        `json:"kopia_version"`
	Image           ImageManifest `json:"image"`
	GCPKMS          struct {
		CryptoKey     string `json:"crypto_key"`
		ProjectNumber string `json:"project_number"`
	} `json:"gcp_kms"`
}

// ImageManifest is the public record of one official recovery image: what
// the sheet prints so a bare machine can fetch, verify and boot it.
type ImageManifest struct {
	Format           string   `json:"format,omitempty"`
	Version          string   `json:"version"`
	Image            string   `json:"image"`
	CompressedSHA256 string   `json:"compressed_sha256"`
	ImageSHA256      string   `json:"image_sha256,omitempty"`
	Locations        []string `json:"locations"`
	FallbackCommand  string   `json:"fallback_command,omitempty"`
	Release          Release  `json:"release,omitempty"`
}

// ImageManifestFormat is the format the image build writes.
const ImageManifestFormat = "wepwawet-recovery-image/1"

// PrepareSheet writes the sheet inputs with placeholders, prefilled from an
// imported image manifest when one exists, or with synthetic values.
func (w *Workspace) PrepareSheet(synthetic bool) (string, error) {
	dir, err := w.ensureDir(dirSheet)
	if err != nil {
		return "", err
	}
	path := w.path(dirSheet, fileSheetIn)
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("%s already exists; edit it or discard the sheet first", path)
	}
	var inputs SheetInputs
	fill := func(field *string, help string) {
		if synthetic {
			*field = "synthetic-" + help
		} else {
			*field = placeholderMark + ": " + help + ">>"
		}
	}
	fill(&inputs.StorageBox.Host, "storage box recovery host")
	fill(&inputs.StorageBox.User, "storage box read-only recovery subaccount")
	fill(&inputs.StorageBox.Password, "storage box recovery password")
	if synthetic {
		inputs.StorageBox.Path = "synthetic-storage-box-target-path"
		inputs.StorageBox.KnownHosts = []string{
			"[synthetic.invalid]:23 ssh-ed25519 c3ludGhldGljLWVkaWQyNTUxOQ==",
			"[synthetic.invalid]:23 ecdsa-sha2-nistp256 c3ludGhldGljLWVjZHNh",
			"[synthetic.invalid]:23 ssh-rsa c3ludGhldGljLXJzYQ==",
		}
	} else {
		fill(&inputs.StorageBox.Path, "storage box target path relative to the recovery account")
		inputs.StorageBox.KnownHosts = []string{placeholderMark + ": every authenticated Storage Box known_hosts line>>"}
	}
	fill(&inputs.B2.Endpoint, "s3 endpoint")
	fill(&inputs.B2.Region, "s3 region")
	fill(&inputs.B2.Bucket, "bucket")
	if synthetic {
		inputs.B2.Prefix = "synthetic-b2-target-prefix"
	} else {
		fill(&inputs.B2.Prefix, "b2 target prefix including trailing slash")
	}
	fill(&inputs.B2.KeyID, "b2 read-only key id")
	fill(&inputs.B2.ApplicationKey, "b2 read-only application key")
	fill(&inputs.KopiaPassphrase, "kopia repository passphrase")
	fill(&inputs.GCPKMS.CryptoKey, "projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>")
	fill(&inputs.GCPKMS.ProjectNumber, "gcp project number")
	if body, err := os.ReadFile(w.path(fileImageInfo)); err == nil {
		if err := json.Unmarshal(body, &inputs.Image); err != nil {
			return "", errors.New("the imported image manifest is unusable")
		}
		inputs.KopiaVersion = inputs.Image.Release.Tools["kopia"]
		if inputs.KopiaVersion == "" {
			fill(&inputs.KopiaVersion, "exact Kopia version printed by `kopia --version`")
		}
	} else if synthetic {
		inputs.Image = ImageManifest{Version: "synthetic", Image: "wepwawet-recovery-amd64-synthetic.qcow2.zst",
			CompressedSHA256: strings.Repeat("0", 64), Locations: []string{"synthetic://nowhere"}}
		inputs.KopiaVersion = "kopia version 0.23.1 synthetic"
	} else {
		fill(&inputs.Image.Version, "image version")
		fill(&inputs.Image.Image, "image file name")
		fill(&inputs.Image.CompressedSHA256, "sha256 of the qcow2.zst")
		inputs.Image.Locations = []string{placeholderMark + ": download location>>"}
		fill(&inputs.KopiaVersion, "exact Kopia version printed by `kopia --version`")
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(inputs); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, body.Bytes(), 0o600); err != nil {
		return "", err
	}
	_ = dir
	return path, nil
}

// RenderSheet renders the physical recovery root for the built candidate
// into the workspace as a PDF. It is the only artifact whose plaintext may
// cross to the host, and only through `print`. A real candidate's sheet is
// rendered only once its exact repository access reads that candidate back
// from both destinations.
func (w *Workspace) RenderSheet(now time.Time) (string, error) {
	identity, err := w.LoadIdentity()
	if err != nil {
		return "", err
	}
	candidate, err := w.LoadCandidate()
	if err != nil {
		return "", err
	}
	if candidate.Recipient != identity.Recipient() {
		return "", errors.New("the candidate is sealed to another recipient than the loaded identity")
	}
	inputs, err := w.sheetInputs()
	if err != nil {
		return "", err
	}
	if !candidate.Synthetic {
		if err := w.verifySheet(inputs, candidate); err != nil {
			return "", err
		}
	}
	lines := sheetLines(identity, candidate, inputs, now)
	out := w.path(dirSheet, fileSheetPDF)
	if err := os.WriteFile(out, renderPDF(lines), 0o600); err != nil {
		return "", err
	}
	return out, nil
}

// sheetInputs reads the prepared inputs and refuses placeholders and
// incomplete values.
func (w *Workspace) sheetInputs() (SheetInputs, error) {
	var inputs SheetInputs
	path := w.path(dirSheet, fileSheetIn)
	if err := requirePrivateFile(path); err != nil {
		return inputs, fmt.Errorf("sheet inputs: %w (run `sheet prepare`)", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return inputs, err
	}
	if strings.Contains(string(body), placeholderMark) {
		return inputs, errors.New("the sheet inputs still hold a placeholder")
	}
	if err := json.Unmarshal(body, &inputs); err != nil {
		return inputs, errors.New("the sheet inputs are not usable JSON")
	}
	if inputs.Image.Version == "" || inputs.Image.Image == "" || !digestRE.MatchString(inputs.Image.CompressedSHA256) || len(inputs.Image.Locations) == 0 {
		return inputs, errors.New("the sheet inputs name no complete recovery image (version, image, compressed_sha256, locations)")
	}
	for name, value := range map[string]string{
		"Storage Box host": inputs.StorageBox.Host, "Storage Box user": inputs.StorageBox.User,
		"Storage Box password": inputs.StorageBox.Password, "Storage Box path": inputs.StorageBox.Path,
		"B2 endpoint": inputs.B2.Endpoint, "B2 region": inputs.B2.Region, "B2 bucket": inputs.B2.Bucket,
		"B2 prefix": inputs.B2.Prefix, "B2 key id": inputs.B2.KeyID,
		"B2 application key": inputs.B2.ApplicationKey, "Kopia passphrase": inputs.KopiaPassphrase,
		"Kopia version": inputs.KopiaVersion,
	} {
		if strings.TrimSpace(value) == "" {
			return inputs, fmt.Errorf("the sheet inputs name no %s", name)
		}
	}
	if len(inputs.StorageBox.KnownHosts) == 0 {
		return inputs, errors.New("the sheet inputs name no Storage Box known_hosts lines")
	}
	for _, line := range inputs.StorageBox.KnownHosts {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.ContainsAny(line, "\r\n") {
			return inputs, errors.New("the sheet inputs contain an unusable Storage Box known_hosts line")
		}
		if _, err := base64.StdEncoding.DecodeString(fields[2]); err != nil {
			return inputs, errors.New("the sheet inputs contain an unusable Storage Box host key")
		}
	}
	return inputs, nil
}

func sheetLines(identity Identity, candidate Candidate, in SheetInputs, now time.Time) []string {
	title := "NOSTREKA RECOVERY SHEET"
	if candidate.Synthetic {
		title += " - SYNTHETIC TEST, AUTHORIZES NOTHING"
	}
	l := []string{
		title,
		fmt.Sprintf("generation %s   rendered %s", candidate.Generation, now.UTC().Format(time.RFC3339)),
		"This sheet plus either surviving recovery repository reconstructs Nostreka.",
		"Every value is printed as text; nothing here needs a phone or a scanner.",
		"",
		"1. RECOVERY IDENTITY (private age identity; opens all five envelopes)",
	}
	l = appendSheetValue(l, "identity", identity.X25519Identity.String())
	l = appendSheetValue(l, "recipient", candidate.Recipient)
	l = append(l,
		"",
		"2. AUTHORIZED ROOT-OF-TRUST MANIFEST SHA-256",
	)
	l = appendSheetValue(l, "digest", candidate.RootOfTrustSHA256)
	l = appendSheetValue(l, "activation phrase", candidate.ActivationPhrase)
	l = append(l,
		"",
		"3. STORAGE BOX (read-only recovery subaccount, Kopia sftp, port 23)",
	)
	l = appendSheetValue(l, "host", in.StorageBox.Host)
	l = appendSheetValue(l, "user", in.StorageBox.User)
	l = appendSheetValue(l, "password", in.StorageBox.Password)
	l = appendSheetValue(l, "recovery-account-relative target path", in.StorageBox.Path)
	l = append(l,
		"   Complete authenticated known_hosts lines are embedded literally in section 9.",
		"",
		"4. BACKBLAZE B2 (read-only application key, Kopia s3)",
	)
	l = appendSheetValue(l, "endpoint", in.B2.Endpoint)
	l = appendSheetValue(l, "region", in.B2.Region)
	l = appendSheetValue(l, "bucket", in.B2.Bucket)
	l = appendSheetValue(l, "target prefix", in.B2.Prefix)
	l = appendSheetValue(l, "key id", in.B2.KeyID)
	l = appendSheetValue(l, "application key", in.B2.ApplicationKey)
	l = append(l, "", "5. KOPIA REPOSITORY PASSPHRASE (both repositories)")
	l = appendSheetValue(l, "passphrase", in.KopiaPassphrase)
	l = appendSheetValue(l, "pinned CLI", in.KopiaVersion)
	l = append(l, "", "6. OFFICIAL RECOVERY IMAGE")
	l = appendSheetValue(l, "version", in.Image.Version)
	l = appendSheetValue(l, "file", in.Image.Image)
	l = appendSheetValue(l, "sha256", in.Image.CompressedSHA256)
	for _, location := range in.Image.Locations {
		l = appendSheetValue(l, "location", location)
	}
	l = append(l,
		"",
		"7. GCP KMS (OpenBao seal). An OpenBao recovery share CANNOT replace this key;",
		"   its permanent destruction is outside the disaster model.",
	)
	l = appendSheetValue(l, "key", in.GCPKMS.CryptoKey)
	l = appendSheetValue(l, "project number", in.GCPKMS.ProjectNumber)
	l = append(l,
		"",
		"8. START THE WORKBENCH (host with Wepwawet, qemu, zstd, ssh)",
		"   IMG='<file from section 6>'; SHA='<sha256 from section 6>'",
		"   printf '%s  %s\\n' \"$SHA\" \"$IMG\" | sha256sum -c -",
		"   wepwawet recovery workbench --image \"$IMG\" --sha256 \"$SHA\"",
		"   # In another host terminal:",
		"   wepwawet recovery shell",
		"   # Direct-boot fallback (console only):",
		"   zstd -d \"$IMG\"",
		"   qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 4096 -smp 2 -nographic \\",
		"     -drive file=\"${IMG%.zst}\",if=virtio,format=qcow2,snapshot=on \\",
		"     -netdev user,id=n0 -device virtio-net-pci,netdev=n0",
		"",
		"9. RESTORE ONE SEED FROM EACH DESTINATION, ONE AT A TIME (inside the shell)",
		"   WS=/run/wepwawet-recovery; CFG=$WS/kopia.config; CACHE=$WS/kopia-cache",
		"   SEED=$WS/seed; KNOWN=$WS/storage-box.known-hosts",
		"   ROT='<digest from section 2>'; SB_HOST='<host from section 3>'",
		"   SB_USER='<user from section 3>'; SB_PATH='<target path from section 3>'",
		"   export KOPIA_PASSWORD='<passphrase from section 5>'",
		"   # Reconstruct the authenticated known_hosts record exactly; do not scan the network.",
	)
	l = append(l, knownHostsCommands(in.StorageBox.KnownHosts)...)
	l = append(l,
		"   SB_PASSWORD='<password from section 3>'",
		"   kopia --config-file=\"$CFG\" repository connect sftp \\",
		"     --readonly --host=\"$SB_HOST\" --port=23 --username=\"$SB_USER\" \\",
		"     --path=\"$SB_PATH\" --sftp-password=\"$SB_PASSWORD\" --known-hosts=\"$KNOWN\" \\",
		"     --cache-directory=\"$CACHE\" --content-cache-size-mb=128 \\",
		"     --content-cache-size-limit-mb=256 --metadata-cache-size-mb=64 \\",
		"     --metadata-cache-size-limit-mb=128 --no-check-for-updates",
		"   # B2, after completing and clearing the Storage Box restore below:",
		"   B2_BUCKET='<bucket from section 4>'; B2_PREFIX='<target prefix from section 4>'",
		"   B2_ENDPOINT='<endpoint from section 4>'; B2_REGION='<region from section 4>'",
		"   export AWS_ACCESS_KEY_ID='<key id from section 4>'",
		"   export AWS_SECRET_ACCESS_KEY='<application key from section 4>'",
		"   kopia --config-file=\"$CFG\" repository connect s3 \\",
		"     --readonly --bucket=\"$B2_BUCKET\" --prefix=\"$B2_PREFIX\" \\",
		"     --endpoint=\"$B2_ENDPOINT\" --region=\"$B2_REGION\" \\",
		"     --cache-directory=\"$CACHE\" --content-cache-size-mb=128 \\",
		"     --content-cache-size-limit-mb=256 --metadata-cache-size-mb=64 \\",
		"     --metadata-cache-size-limit-mb=128 --no-check-for-updates",
		"   # Run after either connect (credentials remain in the environment for B2):",
		"   ROOT=$(kopia --config-file=\"$CFG\" snapshot list --json --all \\",
		"     --tags \"wepwawet-root-of-trust:$ROT\" \\",
		"     | jq -er 'sort_by(.startTime) | last | .rootEntry.obj')",
		"   kopia --config-file=\"$CFG\" snapshot restore \"$ROOT\" \"$SEED\"",
		"   test \"$(jq -r .format \"$SEED/manifest.json\")\" = wepwawet-recovery-seed/2",
		"   test \"$(jq -r .sealed.manifest_sha256 \"$SEED/manifest.json\")\" = \"$ROT\"",
		"   # Verify every state, artifact and bootstrap file bound by the seed manifest.",
		"   (cd \"$SEED\" && jq -r \\",
		"     '.state[] | \"\\(.sha256)  \\(.artifact)\"' manifest.json | sha256sum -c)",
		"   (cd \"$SEED\" && jq -r \\",
		"     '.artifacts[] | \"\\(.sha256)  artifacts/\\(.path)\"' manifest.json \\",
		"     | sha256sum -c)",
		"   (cd \"$SEED\" && jq -r \\",
		"     '.bootstrap[] | \"\\(.sha256)  bootstrap/\\(.path)\"' manifest.json \\",
		"     | sha256sum -c)",
		"   printf '%s  %s\\n' \"$ROT\" \"$SEED/sealed/root-of-trust/manifest.json\" \\",
		"     | sha256sum -c -",
		"   # Only after that authenticated manifest passes, verify every envelope it names:",
		"   (cd \"$SEED/sealed/root-of-trust\" && jq -r \\",
		"     '.items[] | \"\\(.sha256)  \\(.name)\"' manifest.json | sha256sum -c)",
		"   # Before the other destination: disconnect and destroy this isolated readback.",
		"   kopia --config-file=\"$CFG\" repository disconnect",
		"   rm -rf \"$CFG\" \"$CACHE\" \"$SEED\" \"$KNOWN\"",
		"   unset SB_PASSWORD AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY",
		"   Then follow $SEED/bootstrap after restoring the destination you will use.",
		"   Open an envelope only when the step needs it:",
		"   age -d -i <identity-file> <name>.age \\",
		"     | tar -x -C /run/wepwawet-recovery/material/<name>",
		"",
		"Keep this sheet in a sealed envelope. Destroy the previous generation only after",
		"this one has been activated and its capsule read back from both repositories.",
	)
	return l
}

func appendSheetValue(lines []string, label, value string) []string {
	prefix := "   " + label + " "
	if len(prefix)+len(value) <= pdfMaxColumns {
		return append(lines, prefix+value)
	}
	lines = append(lines, prefix+"(concatenate chunks without spaces):")
	const indent = "     "
	for len(value) > pdfMaxColumns-len(indent) {
		lines = append(lines, indent+value[:pdfMaxColumns-len(indent)])
		value = value[pdfMaxColumns-len(indent):]
	}
	return append(lines, indent+value)
}

func knownHostsCommands(lines []string) []string {
	commands := []string{"   : > \"$KNOWN\""}
	for _, line := range lines {
		commands = append(commands, "   printf '%s' \\")
		for len(line) > 64 {
			commands = append(commands, "     "+shellQuote(line[:64])+" \\")
			line = line[64:]
		}
		commands = append(commands, "     "+shellQuote(line)+" >> \"$KNOWN\"")
		commands = append(commands, "   printf '\\n' >> \"$KNOWN\"")
	}
	return commands
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

// DiscardSheet destroys the rendered sheet and its inputs.
func (w *Workspace) DiscardSheet() error { return removeAll(w.path(dirSheet)) }
