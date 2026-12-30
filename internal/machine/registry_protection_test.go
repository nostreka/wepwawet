package machine_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a heartbeat without a container list passing for a fresh or empty
// one, a backup that reached one destination counting as complete, and another
// host reading the view.
func TestRegistryProtectionReportsWhatRetentionMustKeep(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, id := range []string{"dogwood", "alder"} {
		if err := database.CreateTarget(id, []string{"compose", "backup"}); err != nil {
			t.Fatal(err)
		}
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	call := func(id, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.TLS = targetRequest(id).TLS
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	heartbeat := func(id, extra string) {
		t.Helper()
		body := `{"os":"ubuntu","version":"26.04","architecture":"amd64"` + extra + `}`
		if response := call(id, http.MethodPost, "/api/v1/heartbeat", body); response.Code != http.StatusOK {
			t.Fatalf("heartbeat HTTP %d: %s", response.Code, response.Body.String())
		}
	}
	read := func() store.RegistryProtection {
		t.Helper()
		response := call("dogwood", http.MethodGet, "/api/v1/registry-protection", "")
		var view store.RegistryProtection
		if err := json.Unmarshal(response.Body.Bytes(), &view); response.Code != http.StatusOK || err != nil {
			t.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
		}
		return view
	}
	heartbeat("dogwood", `,"providers":{"backup":{"foundations":["onedev-state"]}}`)
	heartbeat("alder", `,"container_images":["git.example.com/app/web@sha256:1"]`)
	for i, destinations := range [][]string{{"mnemosyne-sftp", "mnemosyne-b2"}, {"mnemosyne-sftp"}} {
		started := []string{"2026-12-28T00:50:03Z", "2026-12-28T06:45:46Z"}[i]
		point := store.BackupPoint{PointID: strings.Repeat(string(rune('a'+i)), 32), TargetID: "dogwood",
			Source: store.ForgeBackupSource, Policy: "standard", RunKind: "manual", Outcome: store.StatusSucceeded,
			StartedAt: started, CompletedAt: started}
		for _, destination := range destinations {
			point.Destinations = append(point.Destinations, store.BackupPointDestination{
				Destination: destination, Outcome: store.StatusSucceeded, Snapshot: "snapshot"})
		}
		if _, err := database.RecordBackupPoint(point); err != nil {
			t.Fatal(err)
		}
	}

	first := read()
	if first.BackupStartedAt != "2026-12-28T00:50:03Z" {
		t.Errorf("backup = %q, want the last one at both destinations", first.BackupStartedAt)
	}
	if _, reported := first.Containers["dogwood"]; reported || len(first.Containers) != 1 ||
		!reflect.DeepEqual(first.Containers["alder"].Images, []string{"git.example.com/app/web@sha256:1"}) {
		t.Errorf("containers = %+v", first.Containers)
	}
	heartbeat("alder", "")
	if again := read(); !reflect.DeepEqual(again.Containers, first.Containers) {
		t.Errorf("a heartbeat without a list changed the inventory: %+v", again.Containers)
	}
	if response := call("alder", http.MethodGet, "/api/v1/registry-protection", ""); response.Code != http.StatusForbidden {
		t.Errorf("another host read the view: HTTP %d", response.Code)
	}
}
