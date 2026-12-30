package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// kopiaBin is the Kopia the recovery image carries; storageBoxPort is the
// Storage Box SFTP port the sheet prints. Tests replace both.
var (
	kopiaBin       = "kopia"
	storageBoxPort = 23
)

// sheetRepository is one destination exactly as the sheet prints it, in
// Kopia's own storage-connection form.
type sheetRepository struct {
	Destination string
	Storage     map[string]any
}

func sheetRepositories(in SheetInputs) []sheetRepository {
	return []sheetRepository{
		{Destination: "mnemosyne-sftp", Storage: map[string]any{"type": "sftp", "config": map[string]any{
			"path": in.StorageBox.Path, "host": in.StorageBox.Host, "port": storageBoxPort,
			"username": in.StorageBox.User, "password": in.StorageBox.Password,
			"knownHostsData": strings.Join(in.StorageBox.KnownHosts, "\n") + "\n",
		}}},
		{Destination: "mnemosyne-b2", Storage: map[string]any{"type": "s3", "config": map[string]any{
			"bucket": in.B2.Bucket, "prefix": in.B2.Prefix, "endpoint": in.B2.Endpoint, "region": in.B2.Region,
			"accessKeyID": in.B2.KeyID, "secretAccessKey": in.B2.ApplicationKey,
		}}},
	}
}

// readRootOfTrust connects to one repository read-only with exactly the
// sheet's values and proves the passphrase opens it. Given a root-of-trust
// digest it also reads the sealed manifest of the newest seed carrying that
// root and proves its digest: the manifest-only readback of the sheet,
// without restoring a seed.
//
// Kopia receives its credentials as a connection token on stdin. Its
// configuration, cache and persisted password stay in a workspace directory
// that is removed afterwards, and it writes no log files.
func (w *Workspace) readRootOfTrust(ctx context.Context, repo sheetRepository, passphrase, digest string) (string, error) {
	dir := w.path(dirVerify, repo.Destination)
	if err := removeAll(dir); err != nil {
		return "", err
	}
	if _, err := w.ensureDir(dirVerify, repo.Destination); err != nil {
		return "", err
	}
	defer removeAll(dir)
	token, err := json.Marshal(map[string]any{"version": "1", "storage": repo.Storage, "password": passphrase})
	if err != nil {
		return "", err
	}
	config := filepath.Join(dir, "kopia.config")
	kopia := func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, kopiaBin, append([]string{
			"--config-file=" + config, "--disable-file-logging", "--disable-content-log"}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "KOPIA_CHECK_FOR_UPDATES=false"}
		for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
			if value, ok := os.LookupEnv(name); ok {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
		}
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			// Kopia's last line ends with the root cause, after the context.
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			message := lines[len(lines)-1]
			if len(message) > 300 {
				message = "..." + message[len(message)-300:]
			}
			return nil, fmt.Errorf("kopia %s: %s", strings.Join(args[:2], " "), message)
		}
		return out, nil
	}
	if _, err := kopia([]byte(base64.RawURLEncoding.EncodeToString(token)),
		"repository", "connect", "from-config", "--token-stdin", "--readonly",
		"--cache-directory="+filepath.Join(dir, "cache"),
		"--content-cache-size-mb=16", "--content-cache-size-limit-mb=64",
		"--metadata-cache-size-mb=16", "--metadata-cache-size-limit-mb=64"); err != nil {
		return "", err
	}
	list := []string{"snapshot", "list", "--json", "--all"}
	if digest != "" {
		list = append(list, "--tags", "wepwawet-root-of-trust:"+digest)
	}
	out, err := kopia(nil, list...)
	if err != nil {
		return "", err
	}
	var snapshots []struct {
		StartTime time.Time `json:"startTime"`
		RootEntry struct {
			Obj string `json:"obj"`
		} `json:"rootEntry"`
	}
	if err := json.Unmarshal(out, &snapshots); err != nil {
		return "", errors.New("kopia snapshot list returned unusable JSON")
	}
	if digest == "" {
		return fmt.Sprintf("access=read-only snapshots=%d", len(snapshots)), nil
	}
	if len(snapshots) == 0 {
		return "", fmt.Errorf("no seed carries root of trust %s", digest)
	}
	newest := snapshots[0]
	for _, snapshot := range snapshots[1:] {
		if snapshot.StartTime.After(newest.StartTime) {
			newest = snapshot
		}
	}
	manifest, err := kopia(nil, "show", newest.RootEntry.Obj+"/sealed/root-of-trust/manifest.json")
	if err != nil {
		return "", err
	}
	if sum := sha256.Sum256(manifest); hex.EncodeToString(sum[:]) != digest {
		return "", fmt.Errorf("the newest seed carrying root of trust %s holds a sealed manifest with another digest", digest)
	}
	return fmt.Sprintf("access=read-only root_of_trust=%s seed_started=%s", digest, newest.StartTime.UTC().Format(time.RFC3339)), nil
}
