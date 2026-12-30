package target

import (
	"os/exec"
	"strings"
	"testing"
)

// Catches dropping application objects named EXTENSION_LOG together with preinstalled extensions.
func TestLoadRestoreSkipsExtensionTOC(t *testing.T) {
	args := loadRestoreArgs("p-alias", 5432, "owner", "db_g2")
	if len(args) != 3 || args[0] != "bash" {
		t.Fatalf("load is not a filtered pg_restore: %v", args)
	}
	if !strings.Contains(args[2], skipExtensionEntries) || !strings.Contains(args[2], "--single-transaction") || strings.Contains(args[2], "|| true") {
		t.Fatalf("load does not require the complete filtered list: %s", args[2])
	}
	const keep = "220; 1259 16512 TABLE public EXTENSION_LOG owner\n3467; 0 16512 TABLE DATA public EXTENSION_LOG owner\n"
	filter := exec.Command("sed", "-E", skipExtensionEntries)
	filter.Stdin = strings.NewReader("2; 3079 16384 EXTENSION - vector\n3475; 0 0 COMMENT - EXTENSION vector\n" + keep)
	if got, err := filter.Output(); err != nil || string(got) != keep {
		t.Fatalf("filtered list = %q, err=%v", got, err)
	}
}

// Catches: staged dump was not loaded because non-public schemas were excluded.
func TestDumpIncludesEveryApplicationSchema(t *testing.T) {
	args := dumpDatabaseArgs("p-alias", 5432, "owner", "db_g1")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "pg_dump") || !strings.Contains(joined, "--format=custom") {
		t.Fatalf("dump is not a custom-format pg_dump: %v", args)
	}
	for i, arg := range args {
		if arg == "-n" || arg == "--schema" || arg == "public" {
			t.Fatalf("dump still restricts schemas at %d: %v", i, args)
		}
	}
}
