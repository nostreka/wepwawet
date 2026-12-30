package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: fleet attention repeatedly decoding the same append-only step history
// or expanding irrelevant artifact projections as deployments accumulate.
func BenchmarkOperatorProblems(b *testing.B) {
	for _, size := range []struct{ deployments, history int }{{1, 70}, {33, 70}} {
		b.Run(fmt.Sprintf("deployments=%d/history=%d", size.deployments, size.history), func(b *testing.B) {
			db := problemsBenchmarkStore(b, size.deployments, size.history)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := db.OperatorProblems(""); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func problemsBenchmarkStore(t testing.TB, deployments, history int) *Store {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.CreateTarget("host", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < deployments; i++ {
		name := fmt.Sprintf("deployment-%02d", i)
		repo, err := db.BindRepository(Binding{Forge: "onedev", ProjectPath: name, ProjectID: int64(i + 1), DefaultBranch: "main", TokenID: name, TokenVerifier: "fixture", TokenAuthority: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		repo, err = db.AttachDeployment(repo.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := db.AcceptRevision(RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: "desired", DocumentSHA: "fixture", Detail: `{}`,
			Units: []Unit{{Name: "app", Target: "host", State: UnitActive, Stateless: true}}}, nil); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]any{"deployment": name, "unit": "app", "padding": strings.Repeat("x", 12*1024)})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < history; j++ {
			id := fmt.Sprintf("operation-%02d-%03d", i, j)
			stamp := fmt.Sprintf("2026-01-01T00:%02d:%02dZ", j/60, j%60)
			if _, err := tx.Exec(`INSERT INTO operations(id,target_id,type,status,created_at,updated_at) VALUES (?,'host','proof.marker','succeeded',?,?)`, id, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`INSERT INTO steps(operation_id,step_key,status,payload) VALUES (?,'execute','succeeded',?)`, id, string(payload)); err != nil {
				t.Fatal(err)
			}
		}
		for j := 0; j < 12; j++ {
			if _, err := tx.Exec(`INSERT INTO product_artifacts(repository_id,source_commit,package_path,digest,reported_at,promotion_state,updated_at) VALUES (?,?,?,'sha256:fixture','2026-01-01','pending','2026-01-01')`, repo.ID, fmt.Sprint(j), "app"); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return db
}
