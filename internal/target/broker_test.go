package target_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const (
	pointA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pointB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pointC = "cccccccccccccccccccccccccccccccc"
	pointD = "dddddddddddddddddddddddddddddddd"
	pointE = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

// kopiaFake answers the fixed Kopia commands the broker runs. It keeps one
// repository per configuration file and copies every snapshotted tree at
// write time, so a later change to the source cannot change what a repository
// holds, and a destination that refuses a write stays empty while its peer
// does not.
type kopiaFake struct {
	t          *testing.T
	home       string
	held       map[string]map[string]fakeSnapshot
	policies   map[string]map[string][]string
	createErr  map[string]error
	restoreMut func(dest string)
	calls      [][]string
}

type fakeSnapshot struct {
	tags map[string]string
	tree string
}

func tagged(args []string, key string) string {
	for i, arg := range args {
		if arg == "--tags" && i+1 < len(args) {
			name, value, found := strings.Cut(args[i+1], ":")
			if found && name == key {
				return value
			}
		}
	}
	return ""
}

func (k *kopiaFake) run(env []string, name string, args ...string) ([]byte, error) {
	k.t.Helper()
	k.calls = append(k.calls, append([]string{name}, args...))
	if !strings.HasPrefix(strings.Join(env, " "), "KOPIA_PASSWORD=") {
		k.t.Fatalf("kopia was invoked without its passphrase in the environment: %v", env)
	}
	for _, arg := range args {
		if strings.Contains(arg, "KOPIA_PASSWORD") || strings.HasPrefix(arg, "--password") {
			k.t.Fatalf("the passphrase reached argv: %v", args)
		}
	}
	if len(args) < 3 || args[0] != "--config-file" {
		k.t.Fatalf("kopia was invoked without a repository configuration: %v", args)
	}
	config, rest := args[1], args[2:]
	repository := filepath.Base(config)
	switch {
	case rest[0] == "policy" && rest[1] == "set":
		if k.policies[config] == nil {
			k.policies[config] = map[string][]string{}
		}
		path := filepath.Clean(rest[2])
		if slicesContain(rest, "--clear-ignore") {
			k.policies[config][path] = nil
		}
		for i, arg := range rest {
			if arg == "--add-ignore" && i+1 < len(rest) {
				k.policies[config][path] = append(k.policies[config][path], rest[i+1])
			}
		}
		return nil, nil
	case rest[0] == "snapshot" && rest[1] == "list":
		point := tagged(rest, "wepwawet-backup-point")
		listed := []string{}
		for id, snapshot := range k.held[config] {
			if snapshot.tags["wepwawet-backup-point"] != point {
				continue
			}
			tags := map[string]string{}
			for key, value := range snapshot.tags {
				tags["tag:"+key] = value
			}
			encoded, _ := json.Marshal(map[string]any{
				"id": id, "rootEntry": map[string]string{"obj": "obj-" + id}, "tags": tags,
			})
			listed = append(listed, string(encoded))
		}
		sort.Strings(listed)
		return []byte("[" + strings.Join(listed, ",") + "]"), nil
	case rest[0] == "snapshot" && rest[1] == "create":
		if err := k.createErr[config]; err != nil {
			return nil, err
		}
		if k.held[config] == nil {
			k.held[config] = map[string]fakeSnapshot{}
		}
		tags := map[string]string{}
		for i, arg := range rest {
			if arg == "--tags" {
				name, value, _ := strings.Cut(rest[i+1], ":")
				tags[name] = value
			}
		}
		id := fmt.Sprintf("snap-%s-%d", repository, len(k.held[config])+1)
		tree := filepath.Join(k.home, "repositories", repository, id)
		source := filepath.Clean(rest[len(rest)-1])
		if err := copyTreeFiltered(source, tree, k.policies[config][source]); err != nil {
			k.t.Fatal(err)
		}
		k.held[config][id] = fakeSnapshot{tags: tags, tree: tree}
		return nil, nil
	case rest[0] == "restore":
		object, dest := rest[1], rest[2]
		file := ""
		if base, within, ok := strings.Cut(object, "/"); ok {
			object, file = base, within
		}
		snapshot, ok := k.held[config][strings.TrimPrefix(object, "obj-")]
		if !ok {
			return nil, errors.New("no such object")
		}
		if file != "" {
			raw, err := os.ReadFile(filepath.Join(snapshot.tree, file))
			if err != nil {
				return nil, err
			}
			return nil, os.WriteFile(dest, raw, 0o600)
		}
		if err := copyTree(snapshot.tree, dest); err != nil {
			k.t.Fatal(err)
		}
		if k.restoreMut != nil {
			k.restoreMut(dest)
		}
		return nil, nil
	default:
		k.t.Fatalf("unexpected kopia command: %v", args)
		return nil, nil
	}
}

func (k *kopiaFake) snapshotsHeld(config, point string) []string {
	var ids []string
	for id, snapshot := range k.held[config] {
		if snapshot.tags["wepwawet-backup-point"] == point {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

type brokerFixture struct {
	cfg   target.BrokerConfig
	kopia *kopiaFake
	home  string
}

func newBrokerFixture(t *testing.T) *brokerFixture {
	t.Helper()
	home, pathErr := filepath.EvalSymlinks(t.TempDir())
	if pathErr != nil {
		t.Fatal(pathErr)
	}
	captureRoot := filepath.Join(home, "capture")
	scratchRoot := filepath.Join(home, "recovery")
	for _, destination := range target.Destinations {
		mkdir(t, filepath.Join(scratchRoot, destination))
	}
	mkdir(t, captureRoot)
	mkdir(t, filepath.Join(home, "seed"))
	live := filepath.Join(home, "live")
	mkdir(t, live)
	for _, name := range []string{"wepwawet.db", "headscale.db"} {
		database, err := store.Open(filepath.Join(live, name))
		if err != nil {
			t.Fatal(err)
		}
		database.Close()
	}
	noiseKey := filepath.Join(live, "noise_private.key")
	writeFile(t, noiseKey, strings.Repeat("0123456789abcdef", 4)+"\n", 0o600)
	token := filepath.Join(live, "openbao-token")
	writeFile(t, token, "capture-token\n", 0o600)
	password := filepath.Join(home, "passphrase")
	writeFile(t, password, "not a real passphrase\n", 0o600)
	moonrakerDatabase := filepath.Join(live, "moonraker.db")
	moonraker, err := store.Open(moonrakerDatabase)
	if err != nil {
		t.Fatal(err)
	}
	moonraker.Close()
	kopia := &kopiaFake{
		t: t, home: home, held: map[string]map[string]fakeSnapshot{},
		policies: map[string]map[string][]string{}, createErr: map[string]error{},
	}
	stamp := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	fixture := &brokerFixture{kopia: kopia, home: home}
	fixture.cfg = target.BrokerConfig{
		KopiaBin: "/usr/local/bin/kopia",
		Repositories: map[string]string{
			target.DestinationMnemosyneSFTP: filepath.Join(home, "sftp.config"),
			target.DestinationMnemosyneB2:   filepath.Join(home, "b2.config"),
		},
		PasswordFile: password, LockPath: filepath.Join(home, "kopia.lock"),
		ReceiptRoot: filepath.Join(home, "receipts"), CaptureRoot: captureRoot, ScratchRoot: scratchRoot,
		SeedRoot: filepath.Join(home, "seed"), SeedInputRoot: filepath.Join(home, "seed-inputs"),
		WepwawetDatabase: filepath.Join(live, "wepwawet.db"), HeadscaleDatabase: filepath.Join(live, "headscale.db"),
		HeadscaleNoisePrivateKey: noiseKey,
		HostSources: map[string]target.HostSourceSpec{
			"holly-printer": {
				Ignore:        []string{"/gcodes/.thumbs/"},
				RequiredFiles: []string{"config/printer.cfg"},
				RequiredTrees: []target.HostSourceTree{{Path: "gcodes", Extensions: []string{".gcode"}, ExcludePrefixes: []string{".thumbs/"}}},
				SQLiteSnapshots: []target.HostSourceSQLiteSnapshot{
					{Input: moonrakerDatabase, Target: "database/moonraker-sql.db"},
				},
			},
			"holly-game": {
				Ignore: []string{
					"/server/.cache/", "/server/backups/", "/server/GameServer.aot.config",
					"/server/GameServer.jar", "/server/Licenses/", "/server/logs/", "/server/telemetry/",
				},
				RequiredFiles: []string{"server/config.json", "deployment/compose.yaml"},
				RequiredTrees: []target.HostSourceTree{{Path: "server/universe"}},
			},
		},
		OpenBaoTokenFile: token,
		Now:              func() time.Time { stamp = stamp.Add(time.Second); return stamp },
		Run: func(env []string, name string, args ...string) ([]byte, error) {
			if name != "/usr/bin/bao" {
				return kopia.run(env, name, args...)
			}
			for _, arg := range args {
				if strings.Contains(arg, "capture-token") {
					t.Fatalf("the OpenBao token reached argv: %v", args)
				}
			}
			if !strings.Contains(strings.Join(env, " "), "BAO_TOKEN=capture-token") {
				t.Fatalf("the OpenBao token was not passed by environment: %v", env)
			}
			writeOpenBaoSnapshot(t, args[len(args)-1])
			return nil, nil
		},
	}
	fixture.openBaoStandby(t, `{"is_self":false,"leader_address":"https://shared.example:8200","leader_cluster_address":"https://192.0.2.22:8201"}`)
	return fixture
}

func (f *brokerFixture) capture(t *testing.T, point, source string) target.BackupResult {
	t.Helper()
	body, _ := json.Marshal(target.BackupRequest{
		Version: 1, Action: target.ActionCapture, Point: point, Kind: target.KindManual,
		Source: source, Policy: "standard", Destinations: append([]string(nil), target.Destinations...),
	})
	var out bytes.Buffer
	if err := target.ServeBackupBroker(bytes.NewReader(body), &out, f.cfg); err != nil {
		t.Fatal(err)
	}
	var result target.BackupResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *brokerFixture) readback(t *testing.T, point, source, destination, snapshot string) target.ReadbackResult {
	t.Helper()
	body, _ := json.Marshal(target.BackupRequest{
		Version: 1, Action: target.ActionReadback, Point: point, Source: source,
		Operation: point, Deadline: f.cfg.Now().Add(12 * time.Hour).UTC().Format(time.RFC3339),
		Policy: "standard", Destination: destination, Snapshot: snapshot,
	})
	var out bytes.Buffer
	if err := target.ServeBackupBroker(bytes.NewReader(body), &out, f.cfg); err != nil {
		t.Fatal(err)
	}
	var result target.ReadbackResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *brokerFixture) openBaoStandby(t *testing.T, response string) {
	t.Helper()
	standby := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/leader" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("expected anonymous leader discovery")
		}
		io.WriteString(w, response)
	}))
	t.Cleanup(standby.Close)
	f.cfg.OpenBaoAddr = standby.URL
	f.cfg.OpenBaoTLSServerName = "example.com"
	f.cfg.OpenBaoRootCAs = x509.NewCertPool()
	f.cfg.OpenBaoRootCAs.AddCert(standby.Certificate())
}

func TestOpenBaoCaptureRejectsNonIPLeader(t *testing.T) {
	f := newBrokerFixture(t)
	f.openBaoStandby(t, `{"leader_cluster_address":"https://shared.example:8201"}`)
	run := f.cfg.Run
	f.cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/bao" {
			t.Fatal("snapshot attempted without a leader IP")
		}
		return run(env, name, args...)
	}
	if result := f.capture(t, pointB, target.SourceOpenBaoRaft); result.Outcome != "failed" {
		t.Fatalf("unexpected capture outcome: %s", result.Outcome)
	}
}

// Catches: a foundation point recorded without every validated component, a
// capture root accumulating superseded per-point trees, a read-back accepting
// a corrupted or symlinked artifact, or the capture token reaching argv.
func TestFoundationPointsCaptureAndReadBackThroughOneBroker(t *testing.T) {
	f := newBrokerFixture(t)
	headscale := f.capture(t, pointA, target.SourceHeadscaleSQLite)
	if headscale.Outcome != "succeeded" || len(headscale.Components) != 2 || len(headscale.Destinations) != 2 {
		t.Fatalf("headscale capture did not validate its two components: %+v", headscale)
	}
	for _, component := range headscale.Components {
		if component.Outcome != "succeeded" || component.SHA256 == "" {
			t.Fatalf("component metadata incomplete: %+v", component)
		}
	}
	if headscale.Destinations[0].Snapshot == headscale.Destinations[1].Snapshot {
		t.Fatal("both destinations reported one shared snapshot identity")
	}
	wantAddr := "BAO_ADDR=" + strings.Replace(f.cfg.OpenBaoAddr, "127.0.0.1", "192.0.2.22", 1)
	run := f.cfg.Run
	f.cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/bao" && (!slices.Contains(env, wantAddr) || !slices.Contains(env, "BAO_TLS_SERVER_NAME=example.com")) {
			t.Fatal("snapshot must use the leader IP, API port and original TLS identity")
		}
		return run(env, name, args...)
	}
	openbao := f.capture(t, pointB, target.SourceOpenBaoRaft)
	if openbao.Outcome != "succeeded" || len(openbao.Components) != 1 || openbao.Components[0].Component != target.ComponentOpenBao {
		t.Fatalf("openbao capture failed: %+v", openbao)
	}
	if f.capture(t, pointA, target.SourceHeadscaleSQLite).Destinations[0].Snapshot != headscale.Destinations[0].Snapshot {
		t.Fatal("a resumed capture did not replay the receipt")
	}
	later := f.capture(t, pointC, target.SourceHeadscaleSQLite)
	if later.Outcome != "succeeded" {
		t.Fatalf("second headscale capture failed: %+v", later)
	}
	entries, err := os.ReadDir(filepath.Join(f.cfg.CaptureRoot, target.SourceHeadscaleSQLite))
	if err != nil || len(entries) != 1 || entries[0].Name() != pointC {
		t.Fatalf("the capture root did not keep only the newest point: %v %v", entries, err)
	}

	read := f.readback(t, pointA, target.SourceHeadscaleSQLite, target.DestinationMnemosyneSFTP, headscale.Destinations[0].Snapshot)
	if read.Outcome != "succeeded" || read.Files == 0 || len(read.Components) != 2 || read.Components[1].SHA256 != headscale.Components[1].SHA256 {
		t.Fatalf("read-back did not reproduce and validate the point: %+v", read)
	}
	wrong := f.readback(t, pointA, target.SourceHeadscaleSQLite, target.DestinationMnemosyneSFTP, "snap-other")
	if wrong.Outcome != "failed" || wrong.Category != "request" {
		t.Fatalf("a read-back of a snapshot the capture never recorded passed: %+v", wrong)
	}
	f.kopia.restoreMut = func(dest string) {
		writeFile(t, filepath.Join(dest, "state", "headscale.sqlite"), "not sqlite", 0o600)
	}
	stale := f.readback(t, pointA, target.SourceHeadscaleSQLite, target.DestinationMnemosyneB2, headscale.Destinations[1].Snapshot)
	if stale.Outcome != "failed" || stale.Category != "runtime" || stale.Components[0].Outcome != "failed" {
		t.Fatalf("a corrupted restored database passed: %+v", stale)
	}
	f.kopia.restoreMut = func(dest string) {
		artifact := filepath.Join(dest, "state", "headscale.sqlite")
		os.Remove(artifact)
		if err := os.Symlink(f.cfg.HeadscaleDatabase, artifact); err != nil {
			t.Fatal(err)
		}
	}
	escape := f.readback(t, pointA, target.SourceHeadscaleSQLite, target.DestinationMnemosyneB2, headscale.Destinations[1].Snapshot)
	if escape.Outcome != "failed" || escape.Category != "runtime" {
		t.Fatalf("a restored symlink escaped bounded validation: %+v", escape)
	}
	f.kopia.restoreMut = nil
	raft := f.readback(t, pointB, target.SourceOpenBaoRaft, target.DestinationMnemosyneB2, openbao.Destinations[1].Snapshot)
	if raft.Outcome != "succeeded" || len(raft.Components) != 1 {
		t.Fatalf("openbao read-back failed: %+v", raft)
	}
}

// Catches: Holly retained state entering the recovery seed, a live Moonraker
// database being copied without SQLite validation or replaced during retry,
// ignored noise entering a point, or incomplete printer and game trees
// passing capture or read-back.
func TestHollyStatePointsCaptureAndReadBackOutsideRecoverySeed(t *testing.T) {
	const (
		sourcePrinter = "holly-printer"
		sourceGame    = "holly-game"
	)
	for _, source := range []string{sourcePrinter, sourceGame} {
		if !target.ValidBackupSource(source) {
			t.Fatalf("host source %s is not a backup source", source)
		}
		if target.ValidFoundationSource(source) {
			t.Fatalf("host source %s entered the recovery-seed foundation set", source)
		}
	}

	f := newBrokerFixture(t)
	printer := filepath.Join(f.cfg.CaptureRoot, sourcePrinter)
	writeFile(t, filepath.Join(printer, "config", "printer.cfg"), "[printer]\n", 0o600)
	mkdir(t, filepath.Join(printer, "gcodes", ".thumbs"))
	writeFile(t, filepath.Join(printer, "gcodes", ".thumbs", "only.gcode"), "thumbnail\n", 0o600)
	partial := f.capture(t, pointC, sourcePrinter)
	if partial.Outcome != "failed" || partial.Category != "runtime" {
		t.Fatalf("printer state without a retained G-code was captured: %+v", partial)
	}
	writeFile(t, filepath.Join(printer, "gcodes", "proof.gcode"), "G28\n", 0o600)

	game := filepath.Join(f.cfg.CaptureRoot, sourceGame)
	writeFile(t, filepath.Join(game, "server", "config.json"), "{}\n", 0o600)
	writeFile(t, filepath.Join(game, "server", "universe", "proof.bin"), "world\n", 0o600)
	writeFile(t, filepath.Join(game, "server", "logs", "excluded.log"), "noise\n", 0o600)
	writeFile(t, filepath.Join(game, "server", "GameServer.jar"), "replaceable\n", 0o600)
	writeFile(t, filepath.Join(game, "deployment", "compose.yaml"), "services: {}\n", 0o600)

	printerPoint := f.capture(t, pointA, sourcePrinter)
	if printerPoint.Outcome != "succeeded" || len(printerPoint.Destinations) != 2 {
		t.Fatalf("printer state capture failed: %+v", printerPoint)
	}
	gamePoint := f.capture(t, pointB, sourceGame)
	if gamePoint.Outcome != "succeeded" || len(gamePoint.Destinations) != 2 {
		t.Fatalf("game state capture failed: %+v", gamePoint)
	}

	snapshotCalls := 0
	f.cfg.SQLiteSnapshot = func(source, destination string) error {
		snapshotCalls++
		return store.Snapshot(source, destination)
	}
	b2Config := f.cfg.Repositories[target.DestinationMnemosyneB2]
	f.kopia.createErr[b2Config] = errors.New("B2 unavailable")
	interrupted := f.capture(t, pointD, sourcePrinter)
	if interrupted.Outcome != "failed" || snapshotCalls != 1 {
		t.Fatalf("interrupted printer capture did not retain one database point: %+v calls=%d", interrupted, snapshotCalls)
	}
	delete(f.kopia.createErr, b2Config)
	resumed := f.capture(t, pointD, sourcePrinter)
	if resumed.Outcome != "succeeded" || snapshotCalls != 1 {
		t.Fatalf("resumed printer capture replaced its retained database point: %+v calls=%d", resumed, snapshotCalls)
	}
	calls := fmt.Sprint(f.kopia.calls)
	for _, rule := range []string{"/gcodes/.thumbs/", "/server/backups/", "/server/GameServer.jar", "/server/logs/"} {
		if !strings.Contains(calls, rule) {
			t.Fatalf("source capture did not install ignore rule %s: %s", rule, calls)
		}
	}

	printerRead := f.readback(t, pointA, sourcePrinter,
		target.DestinationMnemosyneSFTP, printerPoint.Destinations[0].Snapshot)
	if printerRead.Outcome != "succeeded" || printerRead.Files == 0 {
		t.Fatalf("printer state read-back failed: %+v", printerRead)
	}
	printerRestore := filepath.Join(f.cfg.ScratchRoot, target.DestinationMnemosyneSFTP, pointA)
	if _, err := os.Stat(filepath.Join(printerRestore, "gcodes", ".thumbs", "only.gcode")); !os.IsNotExist(err) {
		t.Fatal("the excluded G-code thumbnail was restored")
	}
	gameRead := f.readback(t, pointB, sourceGame,
		target.DestinationMnemosyneB2, gamePoint.Destinations[1].Snapshot)
	if gameRead.Outcome != "succeeded" || gameRead.Files == 0 {
		t.Fatalf("game state read-back failed: %+v", gameRead)
	}
	gameRestore := filepath.Join(f.cfg.ScratchRoot, target.DestinationMnemosyneB2, pointB, "server")
	for _, excluded := range []string{"logs/excluded.log", "GameServer.jar"} {
		if _, err := os.Stat(filepath.Join(gameRestore, filepath.FromSlash(excluded))); !os.IsNotExist(err) {
			t.Fatalf("the excluded game path %s was restored", excluded)
		}
	}

	f.kopia.restoreMut = func(dest string) {
		writeFile(t, filepath.Join(dest, "database", "moonraker-sql.db"), "not sqlite", 0o600)
	}
	corrupt := f.readback(t, pointA, sourcePrinter,
		target.DestinationMnemosyneB2, printerPoint.Destinations[1].Snapshot)
	if corrupt.Outcome != "failed" || corrupt.Category != "runtime" {
		t.Fatalf("a corrupted Moonraker read-back passed: %+v", corrupt)
	}

	f.kopia.restoreMut = func(dest string) {
		if err := os.Remove(filepath.Join(dest, "deployment", "compose.yaml")); err != nil {
			t.Fatal(err)
		}
	}
	stale := f.readback(t, pointB, sourceGame,
		target.DestinationMnemosyneSFTP, gamePoint.Destinations[0].Snapshot)
	if stale.Outcome != "failed" || stale.Category != "runtime" {
		t.Fatalf("an incomplete game read-back passed: %+v", stale)
	}
}

// Catches: a seed assembled from local live state instead of the referenced
// foundation points, a generation whose state does not match the references
// the control plane selected, a half-published capsule reported as two
// copies, a resumed publication rewriting a capsule, or a read-back whose
// tree differs from the published manifest passing.
func TestSeedPointIsAssembledFromReferencedPointsAndReadBack(t *testing.T) {
	f := newBrokerFixture(t)
	inputs := f.cfg.SeedInputRoot
	for _, dir := range []string{"artifacts/bin", "bootstrap/playbook"} {
		mkdir(t, filepath.Join(inputs, filepath.FromSlash(dir)))
	}
	writeFile(t, filepath.Join(inputs, "artifacts", "bin", "wepwawet"), "exact linux amd64 binary\n", 0o755)
	writeFile(t, filepath.Join(inputs, "bootstrap", "playbook", "bootstrap-cedar.yml"), "- hosts: cedar\n", 0o600)
	for _, dir := range []string{"artifacts", "bootstrap"} {
		if err := target.WriteSeedInputManifest(filepath.Join(inputs, dir)); err != nil {
			t.Fatal(err)
		}
	}
	if err := target.WriteSyntheticRootOfTrust(filepath.Join(inputs, "sealed", "root-of-trust")); err != nil {
		t.Fatal(err)
	}
	forge := filepath.Join(f.cfg.CaptureRoot, target.SourceOneDevState)
	writeFile(t, filepath.Join(forge, "site", "db-backup", "2026-08-31_11-05-00.zip"), "export\n", 0o600)
	writeFile(t, filepath.Join(forge, "projects", "7", "git", "HEAD"), "ref\n", 0o600)
	// An absent host tree is an empty mount point in the composed tree: the
	// broker refuses it for this source instead of snapshotting a partial forge.
	mkdir(t, filepath.Join(forge, "conf"))
	if partial := f.capture(t, "ffffffffffffffffffffffffffffffff", target.SourceOneDevState); partial.Outcome != "failed" || partial.Category != "runtime" {
		t.Fatalf("a forge tree without conf was captured: %+v", partial)
	}
	writeFile(t, filepath.Join(forge, "conf", "server.properties"), "port=6610\n", 0o600)

	points := map[string]string{
		target.SourceWepwawetSQLite: pointA, target.SourceHeadscaleSQLite: pointB,
		target.SourceOpenBaoRaft: pointC, target.SourceOneDevState: pointD,
	}
	var references []target.PointReference
	for _, source := range target.FoundationSources {
		captured := f.capture(t, points[source], source)
		if captured.Outcome != "succeeded" {
			t.Fatalf("%s capture failed: %+v", source, captured)
		}
		reference := target.PointReference{Source: source, Point: captured.Point, Components: captured.Components}
		for _, destination := range captured.Destinations {
			reference.Destinations = append(reference.Destinations, target.ReferenceSnapshot{
				Destination: destination.Destination, Snapshot: destination.Snapshot,
			})
		}
		references = append(references, reference)
	}
	// The live stores move on after the foundation points were written; the
	// seed must carry what the points hold, not what is live now.
	database, err := store.Open(f.cfg.WepwawetDatabase)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("later", nil); err != nil {
		t.Fatal(err)
	}
	database.Close()

	publish := func(point string) target.BackupResult {
		body, _ := json.Marshal(target.BackupRequest{
			Version: 1, Action: target.ActionCapture, Point: point, Kind: target.KindManual,
			Source: target.SourceRecoverySeed, Policy: "standard",
			Destinations: append([]string(nil), target.Destinations...), References: references,
		})
		var out bytes.Buffer
		if err := target.ServeBackupBroker(bytes.NewReader(body), &out, f.cfg); err != nil {
			t.Fatal(err)
		}
		var result target.BackupResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	f.kopia.createErr[f.cfg.Repositories[target.DestinationMnemosyneB2]] = errors.New("bucket unreachable")
	half := publish(pointE)
	if half.Outcome != "failed" || half.Category != "kopia" || half.Destinations[0].Outcome != "succeeded" || half.Destinations[1].Outcome != "failed" {
		t.Fatalf("a half-published capsule was not reported honestly: %+v", half)
	}
	delete(f.kopia.createErr, f.cfg.Repositories[target.DestinationMnemosyneB2])
	published := publish(pointE)
	if published.Outcome != "succeeded" || published.Generation == "" || published.ManifestSHA256 == "" ||
		published.RootOfTrustSHA256 == "" || !published.Synthetic || len(published.Components) != 4 {
		t.Fatalf("seed publication did not succeed with its facts: %+v", published)
	}
	if held := f.kopia.snapshotsHeld(f.cfg.Repositories[target.DestinationMnemosyneSFTP], pointE); len(held) != 1 {
		t.Fatalf("the resumed publication rewrote the capsule already held: %v", held)
	}
	selected, err := os.Readlink(filepath.Join(f.cfg.SeedRoot, "selected"))
	if err != nil || filepath.Base(selected) != published.Generation {
		t.Fatalf("the published generation is not selected: %q %v", selected, err)
	}
	generation := filepath.Join(f.cfg.SeedRoot, "generations", published.Generation)
	for _, component := range published.Components {
		digest, err := fileDigestOf(filepath.Join(generation, filepath.FromSlash(component.Artifact)))
		if err != nil || digest != component.SHA256 {
			t.Fatalf("seed state %s is not the referenced point's artifact: %s %v", component.Artifact, digest, err)
		}
	}
	var manifest target.SeedManifest
	raw, _ := os.ReadFile(filepath.Join(generation, "manifest.json"))
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Point != pointE || len(manifest.References) != 4 || manifest.References[3].Point != pointD {
		t.Fatalf("the manifest does not bind the referenced foundation points: %+v", manifest.References)
	}

	read := f.readback(t, pointE, target.SourceRecoverySeed, target.DestinationMnemosyneB2, published.Destinations[1].Snapshot)
	if read.Outcome != "succeeded" || read.ManifestSHA256 != published.ManifestSHA256 || len(read.Components) != 4 || read.Files == 0 {
		t.Fatalf("the capsule read-back did not reproduce the published generation: %+v", read)
	}
	for name, corrupt := range map[string]func(dest string){
		"extra file": func(dest string) { writeFile(t, filepath.Join(dest, "artifacts", "extra"), "unnamed\n", 0o600) },
		"reference": func(dest string) {
			writeFile(t, filepath.Join(dest, "references", "foundation-points.json"), "[]", 0o600)
		},
		"state": func(dest string) {
			os.Chmod(filepath.Join(dest, "state", "headscale.sqlite"), 0o600)
			writeFile(t, filepath.Join(dest, "state", "headscale.sqlite"), "not sqlite", 0o600)
		},
	} {
		f.kopia.restoreMut = corrupt
		drifted := f.readback(t, pointE, target.SourceRecoverySeed, target.DestinationMnemosyneSFTP, published.Destinations[0].Snapshot)
		if drifted.Outcome != "failed" || drifted.Category != "runtime" {
			t.Fatalf("a read-back whose %s differs from the manifest passed: %+v", name, drifted)
		}
	}
	f.kopia.restoreMut = nil
	forgeRead := f.readback(t, pointD, target.SourceOneDevState, target.DestinationMnemosyneSFTP, references[3].Destinations[0].Snapshot)
	if forgeRead.Outcome != "succeeded" {
		t.Fatalf("the forge read-back failed: %+v", forgeRead)
	}
}

func writeOpenBaoSnapshot(t *testing.T, path string) {
	t.Helper()
	state := []byte("sealed raft state\n")
	metadata, err := json.Marshal(map[string]any{
		"Configuration": map[string]any{"Servers": []any{}}, "ConfigurationIndex": 1,
		"ID": "bolt-snapshot", "Index": 42, "Peers": []any{}, "Size": len(state), "Term": 3, "Version": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateHash, metadataHash := sha256.Sum256(state), sha256.Sum256(metadata)
	sums := []byte(fmt.Sprintf("%x  state.bin\n%x  meta.json\n", stateHash, metadataHash))
	members := []struct {
		name string
		body []byte
	}{
		{"meta.json", metadata}, {"state.bin", state},
		{"SHA256SUMS", sums}, {"SHA256SUMS.sealed", []byte("sealed checksums\n")},
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	archive := tar.NewWriter(gz)
	for _, member := range members {
		if err := archive.WriteHeader(&tar.Header{Name: member.name, Mode: 0o600, Size: int64(len(member.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(member.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	mkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func fileDigestOf(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sum.Sum(nil)), nil
}

// copyTree copies files, directories and symlinks with their permissions and
// modification times, the way a faithful restore would.
func copyTree(source, dest string) error {
	return copyTreeFiltered(source, dest, nil)
}

func copyTreeFiltered(source, dest string, ignores []string) error {
	source = filepath.Clean(source)
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel != "." && ignoredByRule(filepath.ToSlash(rel), ignores) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		targetPath := filepath.Join(dest, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, targetPath)
		case info.IsDir():
			return os.MkdirAll(targetPath, info.Mode().Perm()|0o700)
		default:
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.WriteFile(targetPath, raw, info.Mode().Perm()|0o600); err != nil {
				return err
			}
			if err := os.Chmod(targetPath, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chtimes(targetPath, info.ModTime(), info.ModTime())
		}
	})
}

func ignoredByRule(relative string, rules []string) bool {
	path := "/" + strings.TrimPrefix(relative, "/")
	for _, rule := range rules {
		if strings.HasSuffix(rule, "/") {
			root := strings.TrimSuffix(rule, "/")
			if path == root || strings.HasPrefix(path, rule) {
				return true
			}
		} else if path == rule {
			return true
		}
	}
	return false
}

func slicesContain(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func TestSeszatPointKeepsOneExportAndSourceAcrossDestinations(t *testing.T) {
	f := newBrokerFixture(t)
	if target.ValidFoundationSource(target.SourceSeszatState) || !target.ValidHostStateSource(target.SourceSeszatState) {
		t.Fatal("unexpected recovery seed membership")
	}
	if got := f.capture(t, pointA, target.SourceSeszatState); got.Outcome != "failed" {
		t.Fatal("unconfigured owner was accepted")
	}
	run := f.cfg.Run
	f.cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "sync" {
			return nil, nil
		}
		return run(env, name, args...)
	}
	calls := 0
	var paths []string
	f.cfg.SeszatExport = func(dir string) error {
		calls++
		paths = append(paths, dir)
		mkdir(t, filepath.Join(dir, "keep"))
		writeFile(t, filepath.Join(dir, "userdata/environment-id"), "fixture", 0600)
		writeFile(t, filepath.Join(dir, "userdata/secrets/seszat.json"), "{}", 0600)
		return store.Snapshot(f.cfg.WepwawetDatabase, filepath.Join(dir, "userdata/state.sqlite"))
	}
	b2 := f.cfg.Repositories[target.DestinationMnemosyneB2]
	f.kopia.createErr[b2] = errors.New("offline")
	if got := f.capture(t, pointB, target.SourceSeszatState); got.Outcome != "failed" || calls != 1 {
		t.Fatal(got)
	}
	delete(f.kopia.createErr, b2)
	res := f.capture(t, pointB, target.SourceSeszatState)
	if res.Outcome != "succeeded" || calls != 1 {
		t.Fatal(res)
	}
	next := f.capture(t, pointC, target.SourceSeszatState)
	if next.Outcome != "succeeded" || calls != 2 || paths[0] != paths[1] {
		t.Fatal(next)
	}
	for _, conf := range f.cfg.Repositories {
		ok := false
		for _, args := range f.kopia.calls {
			if slicesContain(args, conf) && slicesContain(args, paths[0]) && slicesContain(args, "--compression=zstd") && slicesContain(args, "--splitter=FIXED-128K") && slicesContain(args, "--add-dot-ignore=/") {
				ok = true
			}
		}
		if !ok {
			t.Fatal("missing scoped compression and splitter")
		}
	}
	got := f.readback(t, pointB, target.SourceSeszatState, target.DestinationMnemosyneSFTP, res.Destinations[0].Snapshot)
	if got.Outcome != "succeeded" {
		t.Fatal(got)
	}
	f.kopia.restoreMut = func(dir string) { writeFile(t, filepath.Join(dir, "userdata/state.sqlite"), "broken", 0600) }
	got = f.readback(t, pointB, target.SourceSeszatState, target.DestinationMnemosyneB2, res.Destinations[1].Snapshot)
	if got.Outcome != "failed" {
		t.Fatal("accepted a corrupted SQLite database")
	}
}

func TestSeszatNamedSourcesStayIsolated(t *testing.T) {
	const secondSource = "seszat-state-lee"
	const unconfiguredSource = "seszat-state-other"

	f := newBrokerFixture(t)
	run := f.cfg.Run
	f.cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "sync" {
			return nil, nil
		}
		return run(env, name, args...)
	}

	writeFixture := func(owner string) func(string) error {
		return func(dir string) error {
			mkdir(t, filepath.Join(dir, "keep"))
			writeFile(t, filepath.Join(dir, "keep/owner.txt"), owner, 0600)
			writeFile(t, filepath.Join(dir, "userdata/environment-id"), "env-"+owner, 0600)
			writeFile(t, filepath.Join(dir, "userdata/secrets/seszat.json"), `{"owner":"`+owner+`"}`, 0600)
			return store.Snapshot(f.cfg.WepwawetDatabase, filepath.Join(dir, "userdata/state.sqlite"))
		}
	}

	// Legacy single-owner shorthand must serve seszat-state only and refuse named sources.
	f.cfg.SeszatExport = writeFixture("jamie")
	if got := f.capture(t, pointA, secondSource); got.Outcome != "failed" || got.Category != target.CategoryOwnership {
		t.Fatalf("legacy SeszatExport served named source: %+v", got)
	}
	if _, err := os.Lstat(filepath.Join(f.cfg.CaptureRoot, secondSource)); !os.IsNotExist(err) {
		t.Fatalf("refused source created staging directory: %v", err)
	}

	calls := map[string]int{}
	paths := map[string]string{}
	f.cfg.SeszatExport = nil
	f.cfg.SeszatExports = map[string]func(string) error{
		target.SourceSeszatState: func(dir string) error {
			calls[target.SourceSeszatState]++
			paths[target.SourceSeszatState] = dir
			return writeFixture("jamie")(dir)
		},
		secondSource: func(dir string) error {
			calls[secondSource]++
			paths[secondSource] = dir
			return writeFixture("lee")(dir)
		},
	}

	// An unconfigured named source must fail closed without creating any directory.
	if got := f.capture(t, pointA, unconfiguredSource); got.Outcome != "failed" || got.Category != target.CategoryOwnership {
		t.Fatalf("unconfigured named source was accepted: %+v", got)
	}
	if _, err := os.Lstat(filepath.Join(f.cfg.CaptureRoot, unconfiguredSource)); !os.IsNotExist(err) {
		t.Fatalf("unconfigured source created staging directory: %v", err)
	}

	// Capture Jamie's existing source and Lee's separate source on the same target.
	jamiePoint := f.capture(t, pointB, target.SourceSeszatState)
	if jamiePoint.Outcome != "succeeded" || calls[target.SourceSeszatState] != 1 {
		t.Fatalf("jamie capture failed: %+v", jamiePoint)
	}
	b2 := f.cfg.Repositories[target.DestinationMnemosyneB2]
	f.kopia.createErr[b2] = errors.New("offline")
	if got := f.capture(t, pointC, secondSource); got.Outcome != "failed" || calls[secondSource] != 1 {
		t.Fatalf("first lee capture = %+v, calls=%d", got, calls[secondSource])
	}
	delete(f.kopia.createErr, b2)
	leePoint := f.capture(t, pointC, secondSource)
	if leePoint.Outcome != "succeeded" || calls[secondSource] != 1 {
		t.Fatalf("retried lee capture did not reuse committed export: %+v, calls=%d", leePoint, calls[secondSource])
	}

	// Staging paths must stay separate, preserving seszat-state's exact path.
	wantJamiePath := filepath.Join(f.cfg.CaptureRoot, target.SourceSeszatState, "current")
	wantLeePath := filepath.Join(f.cfg.CaptureRoot, secondSource, "current")
	if paths[target.SourceSeszatState] != wantJamiePath || paths[secondSource] != wantLeePath {
		t.Fatalf("unexpected staging paths: %v", paths)
	}
	if got, err := os.ReadFile(filepath.Join(wantJamiePath, "keep/owner.txt")); err != nil || string(got) != "jamie" {
		t.Fatalf("jamie staging tree disturbed: %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(wantLeePath, "keep/owner.txt")); err != nil || string(got) != "lee" {
		t.Fatalf("lee staging tree wrong: %q, %v", got, err)
	}

	// Both destinations must apply Seszat compression/splitter policy to the named source's own path.
	for _, conf := range f.cfg.Repositories {
		ok := false
		for _, args := range f.kopia.calls {
			if slicesContain(args, conf) && slicesContain(args, wantLeePath) &&
				slicesContain(args, "--compression=zstd") && slicesContain(args, "--splitter=FIXED-128K") &&
				slicesContain(args, "--add-dot-ignore=/") && slicesContain(args, "--ignore-cache-dirs=false") {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("missing scoped Seszat Kopia policy for %s on %s", secondSource, conf)
		}
	}

	// Read back each owner's point independently from both destinations and check isolation.
	if got := f.readback(t, pointB, target.SourceSeszatState, target.DestinationMnemosyneSFTP, jamiePoint.Destinations[0].Snapshot); got.Outcome != "succeeded" {
		t.Fatalf("jamie SFTP read-back failed: %+v", got)
	}
	if got := f.readback(t, pointC, secondSource, target.DestinationMnemosyneSFTP, leePoint.Destinations[0].Snapshot); got.Outcome != "succeeded" {
		t.Fatalf("lee SFTP read-back failed: %+v", got)
	}
	if got := f.readback(t, pointC, secondSource, target.DestinationMnemosyneB2, leePoint.Destinations[1].Snapshot); got.Outcome != "succeeded" {
		t.Fatalf("lee B2 read-back failed: %+v", got)
	}
	if got, err := os.ReadFile(filepath.Join(f.cfg.ScratchRoot, target.DestinationMnemosyneSFTP, pointB, "keep/owner.txt")); err != nil || string(got) != "jamie" {
		t.Fatalf("jamie read-back content = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(f.cfg.ScratchRoot, target.DestinationMnemosyneB2, pointC, "keep/owner.txt")); err != nil || string(got) != "lee" {
		t.Fatalf("lee read-back content = %q, %v", got, err)
	}

	// Cross-source read-back must be refused by repository source tag verification.
	if got := f.readback(t, pointB, secondSource, target.DestinationMnemosyneB2, jamiePoint.Destinations[1].Snapshot); got.Outcome != "failed" {
		t.Fatalf("cross-source read-back was accepted: %+v", got)
	}

	// Named Seszat source read-back must still enforce SQLite integrity checks.
	pointDRes := f.capture(t, pointD, secondSource)
	if pointDRes.Outcome != "succeeded" {
		t.Fatalf("second lee capture failed: %+v", pointDRes)
	}
	f.kopia.restoreMut = func(dir string) { writeFile(t, filepath.Join(dir, "userdata/state.sqlite"), "broken", 0600) }
	if got := f.readback(t, pointD, secondSource, target.DestinationMnemosyneB2, pointDRes.Destinations[1].Snapshot); got.Outcome != "failed" {
		t.Fatalf("named Seszat read-back accepted a corrupted SQLite database: %+v", got)
	}
}
