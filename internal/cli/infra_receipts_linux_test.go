package cli

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
)

func TestLocalInfraReceipts(t *testing.T) {
	t.Setenv(infra.EnvOperator, "jamie")
	t.Setenv(infra.EnvControlTarget, "cedar")
	db, err := store.Open(filepath.Join(t.TempDir(), "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@wepwawet.test." + uuid.NewString(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := infra.Event{ID: uuid.NewString(), Origin: "timer", Mode: "apply", Status: "succeeded", Playbook: "ansible/playbooks/platform/22-wepwawet-target.yml", Started: "2026-12-27T23:30:01Z", Finished: "2026-12-27T23:30:33Z"}
	send := func(subject string, want string) {
		t.Helper()
		c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		accepted, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		go receiveInfra(accepted, db, map[uint32]string{uint32(os.Getuid()): subject})
		json.NewEncoder(c).Encode(e)
		c.CloseWrite()
		ack, _ := io.ReadAll(c)
		if string(ack) != want {
			t.Fatalf("subject %q got %q", subject, ack)
		}
	}
	send("jamie", "")
	send("root", "OK")
	send("root", "OK")
	got, err := db.LatestInfraTrigger(e.Playbook)
	if err != nil || got == nil || got.ID != e.ID || got.Origin != "timer" {
		t.Fatal("seed timer receipt missing from the automation view")
	}
	e.ID = uuid.NewString()
	e.Origin = "ci"
	send("jamie", "")
	e.Playbook = "ansible/playbooks/platform/24-wepwawet-release.yml"
	send("root", "")
	send("jamie", "OK")
	if rows, err := db.InfraHistory("", "", 0); err != nil || len(rows) != 2 {
		t.Fatalf("got %d rows: %v", len(rows), err)
	}
}
