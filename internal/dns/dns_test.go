package dns

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Catches: a queued DNS finalization reading ownership before an earlier apply
// finishes, then deleting a newly claimed public route; actual retirements must
// still remove their records.
func TestTerraformApplyReadsCurrentOwnershipAfterQueuedApply(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "routes.auto.tfvars.json")
	applied := filepath.Join(dir, "applied.json")
	entered := filepath.Join(dir, "entered")
	release := filepath.Join(dir, "release")
	for name, value := range map[string]string{
		"WEPWAWET_TEST_DNS_INPUT": input, "WEPWAWET_TEST_DNS_APPLIED": applied,
		"WEPWAWET_TEST_DNS_ENTERED": entered, "WEPWAWET_TEST_DNS_RELEASE": release,
		"WEPWAWET_TEST_DNS_FIRST": filepath.Join(dir, "first"),
	} {
		t.Setenv(name, value)
	}
	terraform := filepath.Join(dir, "terraform")
	script := `#!/bin/sh
set -eu
case "$2" in
  init) exit 0 ;;
  apply)
    cp "$WEPWAWET_TEST_DNS_INPUT" "$WEPWAWET_TEST_DNS_APPLIED"
    if mkdir "$WEPWAWET_TEST_DNS_FIRST" 2>/dev/null; then
      touch "$WEPWAWET_TEST_DNS_ENTERED"
      while [ ! -f "$WEPWAWET_TEST_DNS_RELEASE" ]; do sleep 0.01; done
    fi
    ;;
  *) exit 97 ;;
esac
`
	if err := os.WriteFile(terraform, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	applier := &Terraform{Dir: dir, Terraform: terraform, PublicZones: []string{"example.com"}}
	var ownershipMu sync.Mutex
	current := []Record{{Host: "old.example.net", Exposure: "private", Answer: "100.64.0.21"}}
	var reads atomic.Int32
	secondRead := make(chan struct{}, 1)
	records := func() ([]Record, error) {
		ownershipMu.Lock()
		defer ownershipMu.Unlock()
		if reads.Add(1) == 2 {
			secondRead <- struct{}{}
		}
		return append([]Record(nil), current...), nil
	}
	done := make(chan error, 2)
	go func() { done <- applier.Apply(ctx, records) }()
	for {
		if _, err := os.Stat(entered); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("first apply exited before holding the provider: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	started := make(chan struct{})
	go func() {
		close(started)
		done <- applier.Apply(ctx, records)
	}()
	<-started
	select {
	case <-secondRead:
		t.Fatal("queued finalization read ownership before the running apply finished")
	case <-time.After(100 * time.Millisecond):
	}
	ownershipMu.Lock()
	current = append(current, Record{Host: "tet.example.com", Exposure: "public",
		IPv4: "192.0.2.2", IPv6: "2001:db8::2"})
	ownershipMu.Unlock()
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	readInput := func() Input {
		t.Helper()
		raw, err := os.ReadFile(applied)
		if err != nil {
			t.Fatal(err)
		}
		var compiled Input
		if err := json.Unmarshal(raw, &compiled); err != nil {
			t.Fatal(err)
		}
		return compiled
	}
	compiled := readInput()
	if len(compiled.Routes) != 1 || len(compiled.PublicRoutes) != 1 || compiled.PublicRoutes["tet.example.com"].IPv4 != "192.0.2.2" {
		t.Fatalf("queued apply lost current ownership: %+v", compiled)
	}
	ownershipMu.Lock()
	current = current[1:]
	ownershipMu.Unlock()
	if err := applier.Apply(ctx, records); err != nil {
		t.Fatal(err)
	}
	compiled = readInput()
	if len(compiled.Routes) != 0 || len(compiled.PublicRoutes) != 1 {
		t.Fatalf("retirement did not remove only the retired route: %+v", compiled)
	}
}

// Catches: the dedicated deployment DNS root accepting a bootstrap, node or
// public name that another Terraform state already owns.
func TestWriteInputRejectsReservedHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.auto.tfvars.json")
	for _, host := range []string{"wepwawet.example.net", "pve-oak.example.net", "pve-aspen.example.net", "hickory.example.net", "hickory-a.example.net", "elm.example.net"} {
		err := WriteInput(path, []Record{{Host: host, Exposure: "private", Answer: "100.64.0.21"}}, nil)
		if err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("expected reserved host %s to be rejected, got %v", host, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("reserved input was written")
	}
}

// Catches: compiling a second deployment route replacing the Terraform input
// so the first private Cloudflare record is deleted.
func TestWriteInputKeepsAllRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.auto.tfvars.json")
	recs := []Record{
		{Host: "wepwawet-proof.example.net", Exposure: "private", Answer: "100.64.0.21"},
		{Host: "portal.example.net", Exposure: "private", Answer: "100.64.0.21"},
		{Host: "*.pages.example", Exposure: "private", Answer: "100.64.0.24"},
	}
	if err := WriteInput(path, recs, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "wepwawet-proof.example.net") || !strings.Contains(text, "portal.example.net") ||
		!strings.Contains(text, "*.pages.example") {
		t.Fatalf("compiled input lost a route:\n%s", text)
	}
}

// Catches: a public alias being written as a private A record or into the wrong
// Cloudflare zone, which would leave one of the cutover hostnames unresolved.
func TestWriteInputCompilesPublicRoutesByConfiguredZone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.auto.tfvars.json")
	recs := []Record{
		{Host: "jamie.example", Exposure: "public", IPv4: "192.0.2.86", IPv6: "2001:db8:403:3956::10"},
		{Host: "www.portfolio.example", Exposure: "public", IPv4: "192.0.2.86", IPv6: "2001:db8:403:3956::10"},
		{Host: "*.link.example.org", Exposure: "public", IPv4: "192.0.2.86", IPv6: "2001:db8:403:3956::10"},
	}
	if err := WriteInput(path, recs, []string{"jamie.example", "portfolio.example", "example.org"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{`"public_routes"`, `"jamie.example"`, `"www.portfolio.example"`, `"zone": "portfolio.example"`, `"*.link.example.org"`, `"zone": "example.org"`, `"ipv6": "2001:db8:403:3956::10"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("compiled public input does not contain %s:\n%s", want, text)
		}
	}
}

// Catches: a rate-limited route finalization hiding Cloudflare's 429 behind
// Terraform's first output line, retries overlapping or bypassing the shared
// cooldown, or each retry running two parallel refreshes.
func TestTerraformApplyClassifiesRateLimitAndUsesOneSerialRefresh(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	t.Setenv("WEPWAWET_TEST_TERRAFORM_CALLS", calls)
	terraform := filepath.Join(dir, "terraform")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$WEPWAWET_TEST_TERRAFORM_CALLS"
case "$*" in
  *" init "*) exit 0 ;;
  *" apply "*)
    if [ "${WEPWAWET_TEST_TERRAFORM_MODE:-}" = timeout ]; then
      exec sleep 1
    fi
    printf '%s\n' 'data.cloudflare_zone.public["example"]: Reading...' >&2
    printf '%s\n' 'Error: failed to read Cloudflare zone' 'with data.cloudflare_zone.public["example"]' 'HTTP status 429: Too Many Requests' >&2
    exit 1
    ;;
  *) exit 97 ;;
esac
`
	if err := os.WriteFile(terraform, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	applier := &Terraform{Dir: dir, Terraform: terraform}
	err := applier.Apply(context.Background(), func() ([]Record, error) { return nil, nil })
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("terraform error = %v, want ErrRateLimited", err)
	}
	if !strings.Contains(err.Error(), "Error: failed to read Cloudflare zone: HTTP status 429: Too Many Requests") {
		t.Fatalf("terraform error hides diagnostic: %v", err)
	}
	raw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], " init ") || !strings.Contains(lines[1], " apply ") {
		t.Fatalf("terraform calls = %q, want one init and one apply", lines)
	}
	if strings.Contains(lines[1], " plan ") || !strings.Contains(lines[1], "-parallelism=1") {
		t.Fatalf("terraform apply was not one serial refresh: %q", lines[1])
	}
	if err := applier.Apply(context.Background(), func() ([]Record, error) { return nil, nil }); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("cooldown error = %v, want ErrRateLimited", err)
	}
	raw, err = os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Split(strings.TrimSpace(string(raw)), "\n")); got != 2 {
		t.Fatalf("terraform calls during cooldown = %d, want 0", got-2)
	}

	t.Setenv("WEPWAWET_TEST_TERRAFORM_MODE", "timeout")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err = (&Terraform{Dir: dir, Terraform: terraform}).Apply(ctx, func() ([]Record, error) { return nil, nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out terraform error = %v, want context deadline", err)
	}
}

// Catches: every activation waiting for Terraform to read all records again
// although no hostname changed, and a skipped apply hiding a real change, a
// failed apply or the first apply after a restart.
func TestTerraformApplySkipsOnlyUnchangedRecords(t *testing.T) {
	dir := t.TempDir()
	calls, fail := filepath.Join(dir, "calls"), filepath.Join(dir, "fail")
	t.Setenv("WEPWAWET_TEST_DNS_CALLS", calls)
	t.Setenv("WEPWAWET_TEST_DNS_FAIL", fail)
	terraform := filepath.Join(dir, "terraform")
	script := `#!/bin/sh
[ "$2" = apply ] || exit 0
echo apply >> "$WEPWAWET_TEST_DNS_CALLS"
[ ! -f "$WEPWAWET_TEST_DNS_FAIL" ]
`
	if err := os.WriteFile(terraform, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	records := func(address string) func() ([]Record, error) {
		return func() ([]Record, error) {
			return []Record{{Host: "app.example.net", Exposure: "private", Answer: address}}, nil
		}
	}
	applier := &Terraform{Dir: dir, Terraform: terraform}
	apply := func(address string, applies int, wantErr bool) {
		t.Helper()
		if err := applier.Apply(context.Background(), records(address)); (err != nil) != wantErr {
			t.Fatalf("apply %s = %v", address, err)
		}
		made, err := os.ReadFile(calls)
		if err != nil || strings.Count(string(made), "apply") != applies {
			t.Fatalf("applies after %s = %q, %v, want %d", address, made, err, applies)
		}
	}
	apply("100.64.0.1", 1, false)
	apply("100.64.0.1", 1, false)
	apply("100.64.0.2", 2, false)
	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	apply("100.64.0.3", 3, true)
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	applier.retryAt = time.Time{}
	// The failed apply may have changed some records, so even the earlier
	// input has to be applied again.
	apply("100.64.0.2", 4, false)
	applier = &Terraform{Dir: dir, Terraform: terraform}
	apply("100.64.0.2", 5, false)
}
