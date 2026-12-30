package store_test

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: two capability grants issued at the same time reading the same
// capability array and overwriting each other, so one authorization silently
// disappears while both calls report success.
func TestConcurrentCapabilityGrantsAllSurvive(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if err := database.CreateTarget("holly", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	granted := []string{"one", "two", "three", "four", "five", "six", "seven", "eight"}
	var wait sync.WaitGroup
	errs := make([]error, len(granted))
	for index, capability := range granted {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errs[index] = database.AddCapability("holly", capability)
		}()
	}
	wait.Wait()
	for index, err := range errs {
		if err != nil {
			t.Fatalf("grant %s: %v", granted[index], err)
		}
	}
	for _, capability := range append(granted, "proof") {
		held, err := database.TargetHasCapability("holly", capability)
		if err != nil {
			t.Fatal(err)
		}
		if !held {
			t.Fatalf("capability %s was overwritten by a concurrent grant", capability)
		}
	}
}
