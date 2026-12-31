package cli_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

type failingDNS struct {
	recs []dns.Record
	err  error
}

func (f *failingDNS) Validate([]dns.Record) error { return nil }

func (f *failingDNS) Apply(_ context.Context, records func() ([]dns.Record, error)) error {
	if f.err != nil {
		return f.err
	}
	var err error
	f.recs, err = records()
	return err
}

// Catches: abandoning a unit leaving its hostname in DNS for good when the
// provider fails once, or withdrawing a hostname another machine serves.
func TestAbandonedUnitLeavesDNSOnceTheProviderAnswers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "proof", "proof/deployment", 91, issued)
	units := []store.Unit{}
	for name, state := range map[string]string{"alder": store.UnitRetired, "hickory": store.UnitActive} {
		if err := database.CreateTarget(name, []string{"compose", "caddy"}); err != nil {
			t.Fatal(err)
		}
		units = append(units, store.Unit{Name: name, Target: name, State: state, Stateless: true})
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: repository.DeploymentID,
		CommitSHA: "retired", DocumentSHA: "doc", Detail: `{}`, Units: units}, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alder", "hickory"} {
		if err := database.ClaimRouteRecords(name, "proof", name, []string{name + ".example.net"},
			contract.ExposurePrivate, true); err != nil {
			t.Fatal(err)
		}
	}

	run := func(want string, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cli.Run(append([]string{"unit", "abandon", "--deployment", "proof", "--unit", "alder"}, args...), &stdout, &stderr)
		if out := stdout.String() + stderr.String(); !strings.Contains(out, want) {
			t.Fatalf("abandon %v = %q, want %q", args, out, want)
		}
	}
	run("--confirm proof/alder", "--confirm", "proof/hickory")
	run("cleanup=pending routes=alder.example.net", "--confirm", "proof/alder")

	applied := &failingDNS{err: errors.New("provider offline")}
	server := machine.New(database, nil, slog.New(slog.DiscardHandler)).WithDNS(applied)
	if err := server.SettleAbandonedUnits(context.Background()); err == nil {
		t.Fatal("a failed DNS apply was reported as settled")
	}
	run("replayed=true cleanup=pending", "--confirm", "proof/alder")
	applied.err = nil
	if err := server.SettleAbandonedUnits(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(applied.recs) != 1 || applied.recs[0].Host != "hickory.example.net" {
		t.Fatalf("DNS records = %+v", applied.recs)
	}
	run("replayed=true cleanup=settled", "--confirm", "proof/alder")
}
