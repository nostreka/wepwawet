package store

import (
	"path/filepath"
	"sync"
	"testing"
)

// Catches: the CLI and a server on its first start both planning the whole
// schema, so the second one fails with "table deployments already exists".
func TestConcurrentFirstOpenMigratesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	var wg sync.WaitGroup
	errs := make([]error, 6)
	start := make(chan struct{})
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			database, err := Open(path)
			if err == nil {
				err = database.Close()
			}
			errs[i] = err
		}()
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}
