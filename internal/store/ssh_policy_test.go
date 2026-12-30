package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
)

const validSSHPolicy = `revision: 1
authority: infrastructure/catalog/ssh-policy.yml
hosts:
  aspen:
    canonical_name: aspen.example.net
    signer: offline
    tailnet_ipv4: 100.64.0.19
    user: root
    port: 22
    aliases: [hypervisor-a]
    routes:
      public: {hostname: 192.0.2.86, port: 22022}
  cedar:
    canonical_name: cedar.example.net
    signer: offline
    tailnet_ipv4: 100.64.0.3
    user: jamie
    port: 22
    routes:
      public: {hostname: 198.51.100.97, port: 22}
`

// Catches: malformed or duplicate fleet identity mutating selected policy,
// reapply losing idempotency, or alternate route aliases rendering without the
// canonical HostKeyAlias that binds every route to one host identity.
func TestSSHPolicyApplyValidateAndRender(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	policyPath := filepath.Join(dir, "ssh-policy.yml")
	if err := os.WriteFile(policyPath, []byte(validSSHPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"ssh-policy", "status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("empty status exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ssh_policy status=absent") {
		t.Fatalf("empty status = %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"ssh-policy", "apply", "--source-revision", revA, policyPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("apply exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "revision=1") ||
		!strings.Contains(stdout.String(), "hosts=aspen,cedar") ||
		!strings.Contains(stdout.String(), "idempotent=false") {
		t.Fatalf("apply output = %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"ssh-policy", "apply", "--source-revision", revB, policyPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("reapply exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "idempotent=true") {
		t.Fatalf("same-content reapply = %q", stdout.String())
	}

	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := database.SSHPolicyCatalog()
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if catalog.SourceRevision != revA || catalog.Revision != 1 || len(catalog.Hosts) != 2 {
		database.Close()
		t.Fatalf("selected catalog = %+v", catalog)
	}
	database.Close()

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"ssh-policy", "render"}, &stdout, &stderr); code != 0 {
		t.Fatalf("render exit %d: %s", code, stderr.String())
	}
	rendered := stdout.String()
	for _, want := range []string{
		"Host aspen hypervisor-a\n",
		"  HostName aspen.example.net\n",
		"  HostKeyAlias aspen.example.net\n",
		"Host aspen-public hypervisor-a-public\n",
		"  HostName 192.0.2.86\n",
		"  Port 22022\n",
		"  HostKeyAlias aspen.example.net\n",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered policy missing %q:\n%s", want, rendered)
		}
	}

	bad := strings.Replace(validSSHPolicy, "cedar.example.net", "aspen.example.net", 1)
	badPath := filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"ssh-policy", "apply", "--source-revision", revB, badPath}, &stdout, &stderr); code == 0 {
		t.Fatal("duplicate canonical identity was accepted")
	}
	database, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err = database.SSHPolicyCatalog()
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if catalog.SourceRevision != revA || len(catalog.Hosts) != 2 {
		database.Close()
		t.Fatalf("invalid apply mutated selected catalog: %+v", catalog)
	}
	database.Close()

	v2 := strings.Replace(validSSHPolicy, "revision: 1", "revision: 2", 1)
	doc, err := sshpolicy.Parse([]byte(v2))
	if err != nil {
		t.Fatal(err)
	}
	database, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplySSHPolicyCatalog(doc, revA); !errors.Is(err, sshpolicy.ErrConflict) {
		database.Close()
		t.Fatalf("same source authored different policy: %v", err)
	}
	database.Close()
}
