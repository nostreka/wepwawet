package target

import (
	"bufio"
	"bytes"
	"database/sql"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSeszatOwnerExport(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, ".local/share/nostreka/host/userdata")
	for name, body := range map[string]string{
		"userdata/environment-id": "fixture", "userdata/secrets/seszat.json": "{}",
		"userdata/local-owner.json":     `{"environmentId":"fixture","ownerSubjects":["one"],"sessionSubjectPrefix":"personal:"}`,
		"userdata/secrets/session.lock": "stale", "userdata/attachments/example.sqlite": "opaque",
		"userdata/browser-artifacts/file": "example", "userdata/server-runtime.json": "runtime",
		"worktrees/topic/file": "workspace", "userdata/cache/ignored": "cache",
		"userdata/settings.json": "{}", "userdata/settings-sync.json": `{"url":"https://settings.example"}`,
		"userdata/settings-sync-state.json": `{"queue":[1]}`, "userdata/secrets/pair.lock-journal": "stale",
	} {
		p := filepath.Join(filepath.Dir(data), name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(home, "keep"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "keep", "project.lock"), []byte("saved"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"state.sqlite", "secrets/peers.sqlite"} {
		db, err := sql.Open("sqlite", filepath.Join(data, file))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE items(body TEXT); INSERT INTO items(rowid,body) VALUES(42,'committed')`); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	if err := exportSeszatHome(home, out); err != nil {
		t.Fatal(err)
	}
	if err := checkSeszatTree(out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"userdata/state.sqlite", "userdata/secrets/peers.sqlite"} {
		db, err := sql.Open("sqlite", "file:"+filepath.Join(out, name)+"?immutable=1")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var v string
		if err := db.QueryRow(`select body from items where rowid=42`).Scan(&v); err != nil || v != "committed" {
			t.Fatal("missing committed row", err)
		}
	}
	for _, name := range []string{"userdata/attachments/example.sqlite", "userdata/browser-artifacts/file", "userdata/settings.json", "userdata/settings-sync.json", "userdata/settings-sync-state.json", "userdata/local-owner.json", "keep/project.lock"} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("missing or exposed %s", name)
		}
		source := filepath.Join(filepath.Dir(data), name)
		if name == "keep/project.lock" {
			source = filepath.Join(home, name)
		}
		want, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(out, name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s changed in the export", name)
		}
	}
	for _, name := range []string{"userdata/state.sqlite-wal", "userdata/state.sqlite-shm", "userdata/secrets/session.lock", "userdata/secrets/pair.lock-journal", "userdata/secrets/seszat.json.lock", "userdata/cache", "userdata/server-runtime.json", "worktrees"} {
		if _, err := os.Lstat(filepath.Join(out, name)); !os.IsNotExist(err) {
			t.Errorf("unexpected %s", name)
		}
	}
}

func TestSeszatKeepSymlinks(t *testing.T) {
	home, _ := seszatLedgerHome(t)
	keep := filepath.Join(home, "keep")
	if err := os.Mkdir(filepath.Join(keep, "project"), 0700); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"project/assets": t.TempDir(),
		"broken":         "../missing",
		"loop":           ".",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(keep, name)); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	if err := exportSeszatHome(home, out); err != nil {
		t.Fatal(err)
	}
	if err := checkSeszatTree(out); err != nil {
		t.Fatal(err)
	}
	for name, want := range links {
		if got, err := os.Readlink(filepath.Join(out, "keep", name)); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want link to %q", name, got, err, want)
		}
	}
}

func TestSeszatRejectsLinksOutsideKeepContents(t *testing.T) {
	for _, name := range []string{"keep", "userdata/secrets/link"} {
		t.Run(name, func(t *testing.T) {
			home, _ := seszatLedgerHome(t)
			out := t.TempDir()
			if err := exportSeszatHome(home, out); err != nil {
				t.Fatal(err)
			}
			src := home
			if name != "keep" {
				src = filepath.Join(home, ".local/share/nostreka/host")
			}
			for _, root := range []string{src, out} {
				path := filepath.Join(root, name)
				if name == "keep" {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(t.TempDir(), path); err != nil {
					t.Fatal(err)
				}
			}
			if err := exportSeszatHome(home, t.TempDir()); err == nil {
				t.Fatal("export accepted link")
			}
			if err := checkSeszatTree(out); err == nil {
				t.Fatal("readback accepted link")
			}
		})
	}
}

func TestCombinedHomeExport(t *testing.T) {
	for _, binding := range []string{"seszat.json", "connect.json"} {
		t.Run(binding, func(t *testing.T) {
			home, ledger := seszatLedgerHome(t)
			secrets := filepath.Dir(ledger)
			tet := filepath.Join(secrets, "tet")
			if binding == "connect.json" {
				if err := os.Rename(filepath.Join(secrets, "seszat.json"), filepath.Join(secrets, binding)); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"tasks", "spaces/personal"} {
				if err := os.MkdirAll(filepath.Join(tet, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			const history = "CREATE TABLE blocked(id TEXT PRIMARY KEY); INSERT INTO blocked VALUES('withdrawn')"
			execSQLite(t, filepath.Join(secrets, binding+".fleet.sqlite"), history)
			if binding == "seszat.json" {
				if err := os.WriteFile(filepath.Join(tet, "connect.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				execSQLite(t, filepath.Join(tet, "connect.json.fleet.sqlite"), history)
			}
			for _, name := range []string{"config.json", "tasks-local.json", "tet.log", "lock", "spaces/personal/data.sqlite", "spaces/personal/project.lock"} {
				if err := os.WriteFile(filepath.Join(tet, name), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			execSQLite(t, filepath.Join(tet, "tet.sqlite"), "CREATE TABLE tet_owner(id INTEGER PRIMARY KEY)")
			db, err := sql.Open("sqlite", filepath.Join(tet, "tasks/tasks.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE tasks(id INTEGER); INSERT INTO tasks VALUES(42); BEGIN; INSERT INTO tasks VALUES(99)`); err != nil {
				t.Fatal(err)
			}
			// A full test directory can exceed the platform's Unix socket path limit.
			t.Chdir(tet)
			listener, err := net.Listen("unix", "1234567890abcdef.sock")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			out := t.TempDir()
			if err := exportSeszatHome(home, out); err != nil {
				t.Fatal(err)
			}
			if err := checkSeszatTree(out); err != nil {
				t.Fatal(err)
			}
			saved := filepath.Join(out, "userdata/secrets/tet")
			if binding == "seszat.json" {
				file := filepath.Join(saved, "connect.json.fleet.sqlite")
				if err := os.Rename(file, file+".saved"); err != nil {
					t.Fatal(err)
				}
				if checkSeszatTree(out) == nil {
					t.Fatal("accepted missing contact revocations")
				}
				if err := os.Rename(file+".saved", file); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"tasks/tasks.db-wal", "tasks/tasks.db-shm", "tasks-local.json", "1234567890abcdef.sock", "tet.log", "lock"} {
				if _, err := os.Lstat(filepath.Join(saved, name)); !os.IsNotExist(err) {
					t.Fatalf("unexpected %s", name)
				}
			}
			for _, name := range []string{"spaces/personal/data.sqlite", "spaces/personal/project.lock"} {
				if b, err := os.ReadFile(filepath.Join(saved, name)); err != nil || string(b) != "{}" {
					t.Fatalf("lost %s", name)
				}
			}
			path := filepath.Join(saved, "tasks/tasks.db")
			restore, err := sql.Open("sqlite", "file:"+escapeSQLiteURI(path)+"?immutable=1")
			if err != nil {
				t.Fatal(err)
			}
			var result string
			err = restore.QueryRow("SELECT group_concat(id) FROM tasks").Scan(&result)
			restore.Close()
			if err != nil || result != "42" {
				t.Fatalf("restored Tasks ledger: %q, %v", result, err)
			}
			if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
				t.Fatal(err)
			}
			if checkSeszatTree(out) == nil {
				t.Fatal("accepted damaged Tasks database")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if checkSeszatTree(out) == nil {
				t.Fatal("accepted missing Tasks database")
			}
		})
	}
}

func seszatLedgerHome(t *testing.T) (home, ledger string) {
	t.Helper()
	home = t.TempDir()
	data := filepath.Join(home, ".local/share/nostreka/host/userdata")
	for _, dir := range []string{filepath.Join(data, "secrets"), filepath.Join(home, "keep")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"environment-id": "fixture", "secrets/seszat.json": "{}"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	execSQLite(t, filepath.Join(data, "state.sqlite"), "CREATE TABLE items(body TEXT)")
	return home, filepath.Join(data, "secrets", seszatLedger)
}

func execSQLite(t *testing.T, path, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

// The writer is another process because POSIX locks do not exclude their own.
func TestSeszatLedgerWithActiveWriter(t *testing.T) {
	if path := os.Getenv("WEPWAWET_TEST_SESZAT_LEDGER"); path != "" {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		input := bufio.NewReader(os.Stdin)
		for _, query := range []string{
			`PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;
			CREATE TABLE sessions (tag TEXT PRIMARY KEY, route TEXT UNIQUE);
			INSERT INTO sessions VALUES ('tag-1','route-1')`,
			// The tiny cache spills uncommitted pages into the ledger itself.
			`PRAGMA cache_size=1; BEGIN; DELETE FROM sessions;
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
			INSERT INTO sessions SELECT 'uncommitted-'||i, 'pending-'||i FROM n`,
		} {
			if _, err := db.Exec(query); err != nil {
				t.Fatal(err)
			}
			fmt.Println("ready")
			input.ReadString('\n')
		}
		return
	}

	home, ledger := seszatLedgerHome(t)
	child := exec.Command(os.Args[0], "-test.run=^TestSeszatLedgerWithActiveWriter$")
	child.Env = append(os.Environ(), "WEPWAWET_TEST_SESZAT_LEDGER="+ledger)
	child.Stderr = os.Stderr
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); child.Wait() })
	output := bufio.NewReader(stdout)

	for _, state := range []string{"committed", "unfinished"} {
		if line, err := output.ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatalf("%s writer: %q %v", state, line, err)
		}
		main, err := os.ReadFile(ledger)
		if err != nil {
			t.Fatal(err)
		}
		journal, err := os.ReadFile(ledger + "-journal")
		if err != nil {
			t.Fatal(err)
		}
		if state == "unfinished" && (len(journal) == 0 || journal[0] == 0 || !bytes.Contains(main, []byte("uncommitted-"))) {
			t.Fatal("the writer left no hot journal to recover")
		}
		out := t.TempDir()
		if err := exportSeszatHome(home, out); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		if err := checkSeszatTree(out); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		restored := filepath.Join(out, "userdata/secrets", seszatLedger)
		db, err := sql.Open("sqlite", "file:"+restored+"?immutable=1")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var tag string
		var count int
		if err := db.QueryRow("SELECT tag FROM sessions WHERE route=?", "route-1").Scan(&tag); err != nil || tag != "tag-1" {
			t.Fatalf("%s: revocation lookup returned %q, %v", state, tag, err)
		}
		if err := db.QueryRow("SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s: %d sessions, %v", state, count, err)
		}
		if _, err := os.Lstat(restored + "-journal"); !os.IsNotExist(err) {
			t.Fatalf("%s: the export kept a journal", state)
		}
		for path, want := range map[string][]byte{ledger: main, ledger + "-journal": journal} {
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s: the export changed the live ledger", state)
			}
		}
		fmt.Fprintln(input)
	}
}

func TestSeszatLedgerRejectsInvalidSources(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T, string){
		"corrupt": func(t *testing.T, ledger string) {
			if err := os.WriteFile(ledger, bytes.Repeat([]byte("corrupt"), 1000), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"no sessions table": func(t *testing.T, ledger string) {
			execSQLite(t, ledger, "CREATE TABLE other(body TEXT)")
		},
		"link": func(t *testing.T, ledger string) {
			target := filepath.Join(t.TempDir(), "ledger")
			execSQLite(t, target, "CREATE TABLE sessions(tag TEXT PRIMARY KEY, route TEXT UNIQUE)")
			if err := os.Symlink(target, ledger); err != nil {
				t.Fatal(err)
			}
		},
		"journal link": func(t *testing.T, ledger string) {
			execSQLite(t, ledger, "CREATE TABLE sessions(tag TEXT PRIMARY KEY, route TEXT UNIQUE)")
			if err := os.Symlink("seszat.json", ledger+"-journal"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			home, ledger := seszatLedgerHome(t)
			prepare(t, ledger)
			if err := exportSeszatHome(home, t.TempDir()); err == nil {
				t.Fatal("accepted an invalid ledger")
			}
		})
	}
}

func TestSeszatLedgerReadback(t *testing.T) {
	home, ledger := seszatLedgerHome(t)
	// The listener has taken its lock but not created the table yet.
	if err := os.WriteFile(ledger, nil, 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := exportSeszatHome(home, out); err != nil {
		t.Fatal(err)
	}
	if err := checkSeszatTree(out); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "userdata/secrets", seszatLedger), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkSeszatTree(out); err == nil {
		t.Fatal("accepted a corrupt staged ledger")
	}
}

func TestReadStableLedgerRetries(t *testing.T) {
	for _, stableAfter := range []int{3, 1000} {
		reads := 0
		main, journal, err := readStableLedger("ledger", func(path string) ([]byte, error) {
			reads++
			if path == "ledger-journal" {
				return nil, os.ErrNotExist
			}
			return []byte(fmt.Sprint(min(reads, stableAfter))), nil
		})
		if stableAfter == 3 && (err != nil || string(main) != "3" || journal != nil || reads != 8) {
			t.Fatalf("got %q, %q, %v after %d reads", main, journal, err, reads)
		}
		if stableAfter == 1000 && (err == nil || reads != 40) {
			t.Fatalf("accepted an unstable ledger or retried without a bound: %v after %d reads", err, reads)
		}
	}
}

func TestSeszatStateSourceValidation(t *testing.T) {
	for _, valid := range []string{
		SourceSeszatState,
		"seszat-state-lee",
		"seszat-state-user-2",
		"seszat-state-a",
	} {
		if !IsSeszatStateSource(valid) || !ValidHostStateSource(valid) || !ValidBackupSource(valid) {
			t.Errorf("rejected valid Seszat source %q", valid)
		}
		if ValidFoundationSource(valid) {
			t.Errorf("Seszat source %q must never enter the recovery seed foundation set", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"seszat-state-",
		"seszat-state--lee",
		"seszat-state-lee-",
		"seszat-state-Lee",
		"seszat-state-lee_1",
		"seszat-state-1owner",
		"seszat-state-../etc",
		"seszat-state-a/b",
		"seszat-state-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 31-char suffix exceeds identMax
		"other-state-lee",
		SourceTetState,
	} {
		if IsSeszatStateSource(invalid) {
			t.Errorf("accepted invalid Seszat source %q", invalid)
		}
		if invalid != SourceTetState && invalid != "other-state-lee" && ValidBackupSource(invalid) {
			t.Errorf("ValidBackupSource accepted %q", invalid)
		}
	}
}

func TestParseSeszatUsers(t *testing.T) {
	got, err := ParseSeszatUsers("jamie", "")
	if err != nil || len(got) != 1 || got[SourceSeszatState] != "jamie" {
		t.Fatalf("single user = %v, %v", got, err)
	}
	got, err = ParseSeszatUsers("jamie", "seszat-state-lee=lee")
	if err != nil || len(got) != 2 || got[SourceSeszatState] != "jamie" || got["seszat-state-lee"] != "lee" {
		t.Fatalf("combined users = %v, %v", got, err)
	}
	got, err = ParseSeszatUsers("", "seszat-state=jamie, seszat-state-lee=lee")
	if err != nil || len(got) != 2 || got[SourceSeszatState] != "jamie" || got["seszat-state-lee"] != "lee" {
		t.Fatalf("map-only users = %v, %v", got, err)
	}
	got, err = ParseSeszatUsers("jamie", "seszat-state=jamie,seszat-state-lee=lee")
	if err != nil || len(got) != 2 {
		t.Fatalf("matching default and map = %v, %v", got, err)
	}
	if got, err := ParseSeszatUsers("", ""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v", got, err)
	}
	for _, tc := range []struct {
		name, single, mapping string
	}{
		{"root single", "root", ""},
		{"invalid single", "Jamie", ""},
		{"conflicting default", "jamie", "seszat-state=lee"},
		{"duplicate source", "", "seszat-state-lee=lee,seszat-state-lee=other"},
		{"duplicate account in map", "", "seszat-state=jamie,seszat-state-lee=jamie"},
		{"duplicate account across env", "jamie", "seszat-state-lee=jamie"},
		{"non-seszat source", "", "tet-state=tet"},
		{"invalid source suffix", "", "seszat-state-=lee"},
		{"path source", "", "seszat-state-../x=lee"},
		{"root in map", "", "seszat-state-lee=root"},
		{"missing equals", "", "seszat-state-lee"},
		{"empty account", "", "seszat-state-lee="},
		{"trailing comma", "", "seszat-state-lee=lee,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseSeszatUsers(tc.single, tc.mapping); err == nil {
				t.Fatalf("accepted invalid config (%q, %q): %v", tc.single, tc.mapping, got)
			}
			if exporters := SeszatExporters(tc.single, tc.mapping); exporters != nil {
				t.Fatalf("SeszatExporters did not fail closed for (%q, %q)", tc.single, tc.mapping)
			}
		})
	}
}
