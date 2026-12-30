package target

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func gcImageID(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }

type gcDockerFixture struct {
	Images     map[string][]string
	Containers map[string]string
	PSCalls    int
	Removals   []string
}

// Catches: tagged duplicates or stopped/one-shot/new containers being treated
// as disposable images, and shared image sizes being reported as freed bytes.
func TestCleanupImagesProtectsReferencesAndMeasuresStorage(t *testing.T) {
	if os.Getenv("WEPWAWET_GC_HELPER") == "1" {
		runGCDockerFixture()
		return
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEPWAWET_GC_HELPER", "1")
	t.Setenv("WEPWAWET_GC_EXECUTABLE", executable)
	t.Setenv("WEPWAWET_GC_FIXTURE", filepath.Join(dir, "state.json"))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nexec \"$WEPWAWET_GC_EXECUTABLE\" -test.run=^TestCleanupImagesProtectsReferencesAndMeasuresStorage$ -- \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	state := gcDockerFixture{Images: map[string][]string{
		gcImageID("a"): {"repo:running"}, gcImageID("b"): {"repo:stopped"}, gcImageID("c"): {"repo:oneshot"},
		gcImageID("d"): {"repo:race"}, gcImageID("e"): {"repo:old", "repo:other"}, gcImageID("f"): {"repo:failure"},
	}, Containers: map[string]string{"running": gcImageID("a"), "stopped": gcImageID("b"), "oneshot": gcImageID("c")}}
	saveGCFixture(state)
	rt := &gcMeasuredRuntime{}
	preview, err := CleanupImages(context.Background(), rt, ImageGCModePreview)
	if err != nil || preview.CandidateCount != 3 || preview.ReclaimedBytes != nil || rt.measures != 0 {
		t.Fatalf("preview: %+v err=%v", preview, err)
	}
	if len(loadGCFixture().Removals) != 0 {
		t.Fatal("preview mutated the engine")
	}
	status, raw, err := RunImageCleanup(context.Background(), rt, `{"mode":"apply"}`)
	if err == nil || status != statusFailed {
		t.Fatalf("partial failure: %s %s %v", status, raw, err)
	}
	var result ImageCleanupResult
	if json.Unmarshal([]byte(raw), &result) != nil || result.Validate() != nil {
		t.Fatalf("bad receipt %s", raw)
	}
	if result.CandidateCount != 3 || result.RemovedCount != 1 || !slices.Equal(result.Removed, []string{gcImageID("e")}) || result.FailedCount != 1 || *result.ReclaimedBytes != 75 {
		t.Fatalf("result: %+v", result)
	}
	if strings.Contains(raw, "fixture diagnostic") {
		t.Fatal("diagnostic reached receipt")
	}
	after := loadGCFixture()
	if !slices.Equal(after.Removals, []string{"repo:old", "repo:other"}) {
		t.Fatalf("removed %v", after.Removals)
	}
	for _, letter := range []string{"a", "b", "c", "d"} {
		if _, ok := after.Images[gcImageID(letter)]; !ok {
			t.Fatalf("protected image %s disappeared", letter)
		}
	}
}

type gcMeasuredRuntime struct {
	DockerRuntime
	measures int
}

func (*gcMeasuredRuntime) ImageFilesystems(context.Context) ([]string, error) {
	return []string{"fixture"}, nil
}
func (r *gcMeasuredRuntime) ImageFilesystemUsage([]string) (int64, error) {
	r.measures++
	if r.measures == 1 {
		return 1000, nil
	}
	return 925, nil
}

func loadGCFixture() gcDockerFixture {
	raw, err := os.ReadFile(os.Getenv("WEPWAWET_GC_FIXTURE"))
	if err != nil {
		panic(err)
	}
	var state gcDockerFixture
	if err := json.Unmarshal(raw, &state); err != nil {
		panic(err)
	}
	return state
}
func saveGCFixture(state gcDockerFixture) {
	raw, _ := json.Marshal(state)
	if err := os.WriteFile(os.Getenv("WEPWAWET_GC_FIXTURE"), raw, 0600); err != nil {
		panic(err)
	}
}
func runGCDockerFixture() {
	args := os.Args[slices.Index(os.Args, "--")+1:]
	if len(args) < 3 || args[0] != "--host" || args[1] != "unix:///var/run/docker.sock" {
		panic("wrong engine")
	}
	args = args[2:]
	state := loadGCFixture()
	switch {
	case slices.Equal(args, []string{"image", "ls", "-aq", "--no-trunc"}):
		for id, refs := range state.Images {
			for range refs {
				fmt.Println(id)
			}
		}
	case args[0] == "image" && args[1] == "inspect":
		wanted := args[2]
		for id, refs := range state.Images {
			if id == wanted || slices.Contains(refs, wanted) {
				json.NewEncoder(os.Stdout).Encode([]any{map[string]any{"Id": id, "Size": 400, "RepoTags": refs}})
				os.Exit(0)
			}
		}
		fmt.Fprintln(os.Stderr, "Error: No such image: "+wanted)
		os.Exit(1)
	case slices.Equal(args, []string{"ps", "-aq", "--no-trunc"}):
		state.PSCalls++
		// Preview inventory and apply inventory see no race; the removal-time
		// reference check sees a newly created stopped container.
		if state.PSCalls >= 3 {
			state.Containers["new-stopped"] = gcImageID("d")
		}
		saveGCFixture(state)
		for id := range state.Containers {
			fmt.Println(id)
		}
	case args[0] == "container" && args[1] == "inspect":
		for _, id := range args[4:] {
			json.NewEncoder(os.Stdout).Encode(map[string]string{"id": id, "image": state.Containers[id]})
		}
	case args[0] == "image" && args[1] == "rm" && len(args) == 4 && args[2] == "--no-prune":
		wanted := args[3]
		if wanted == "repo:failure" {
			fmt.Fprintln(os.Stderr, "fixture diagnostic must remain local")
			os.Exit(1)
		}
		for id, refs := range state.Images {
			if id == wanted || slices.Contains(refs, wanted) {
				for _, used := range state.Containers {
					if used == id {
						panic("deleted container image")
					}
				}
				state.Removals = append(state.Removals, wanted)
				refs = slices.DeleteFunc(refs, func(ref string) bool { return ref == wanted })
				if len(refs) == 0 {
					delete(state.Images, id)
				} else {
					state.Images[id] = refs
				}
				saveGCFixture(state)
				os.Exit(0)
			}
		}
		panic("removed absent image")
	default:
		panic("unexpected docker command: " + strings.Join(args, " "))
	}
	os.Exit(0)
}

type gcFailingRuntime struct {
	DockerRuntime
	calls int
}

func (r *gcFailingRuntime) ImageInventory(context.Context) ([]ImageRecord, error) {
	r.calls++
	return nil, fmt.Errorf("engine unavailable")
}

// Catches: maintenance entering an open activation's lane or a cleanup failure
// invalidating its already successful receipt instead of being retried later.
func TestImageMaintenanceWaitsAndKeepsActivationSuccessful(t *testing.T) {
	journal, err := OpenJournal(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, _, err := journal.Receive("activation", "execute", OpActivate); err != nil {
		t.Fatal(err)
	}
	rt := &gcFailingRuntime{}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	maintainImages(context.Background(), journal, rt, log)
	if rt.calls != 0 {
		t.Fatal("cleanup overlapped open activation")
	}
	if err := journal.Finish("activation", "execute", statusSucceeded, `{"healthy":true}`); err != nil {
		t.Fatal(err)
	}
	maintainImages(context.Background(), journal, rt, log)
	maintainImages(context.Background(), journal, rt, log)
	record, done, err := journal.Receive("activation", "execute", OpActivate)
	if err != nil || !done || record.Status != statusSucceeded || record.Result != `{"healthy":true}` || rt.calls != 2 || !strings.Contains(logs.String(), "automatic image cleanup failed") {
		t.Fatalf("status=%+v done=%v calls=%d err=%v logs=%s", record, done, rt.calls, err, logs.String())
	}
}
