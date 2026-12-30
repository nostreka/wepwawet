package target_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

type fakeIssuer struct {
	host  string
	csr   string
	signs int
}

func (f *fakeIssuer) Sign(host, csrPEM string) (string, string, string, error) {
	f.host = host
	f.csr = csrPEM
	f.signs++
	return "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
		"-----BEGIN CERTIFICATE-----\nMIIBCA\n-----END CERTIFICATE-----",
		"aa:bb", nil
}

func writeTestLeaf(t *testing.T, dir, host string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Catches: a private route step returning or persisting the target private key.
func TestPublishRouteKeepsKeyOnTarget(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	issuer := &fakeIssuer{}
	reloads := 0
	pub := target.Publisher{
		Issuer:   issuer,
		CaddyDir: caddyDir,
		BindIP:   "100.64.0.21",
		Reload:   func() error { reloads++; return nil },
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA:        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		Deployment: "wepwawet-proof", Unit: "alder",
	}}
	var bundle target.Bundle
	json.Unmarshal([]byte(proofBundle("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")), &bundle)
	bundle.Routes = []target.Route{{Service: "proof", Endpoint: "web",
		Host: "wepwawet-proof.example.net", Exposure: "private"}}
	payload, _ := json.Marshal(bundle)

	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	if strings.Contains(result, "BEGIN") || strings.Contains(result, "PRIVATE") || strings.Contains(issuer.csr, "PRIVATE") {
		t.Fatalf("private key left the target: %s", result)
	}
	if !strings.Contains(result, `"host":"wepwawet-proof.example.net"`) {
		t.Fatalf("result lost the route host: %s", result)
	}
	if !strings.Contains(issuer.csr, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("issuer did not receive a CSR: %q", issuer.csr)
	}
	key, err := os.ReadFile(filepath.Join(caddyDir, "wepwawet-proof.example.net.key"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(key), "BEGIN EC PRIVATE KEY") {
		t.Fatalf("target key file is missing: %q", key)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "wepwawet-proof.example.net.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fragment), "bind 100.64.0.21") || strings.Contains(string(fragment), "0.0.0.0") {
		t.Fatalf("fragment is not Tailnet-bound:\n%s", fragment)
	}
	if reloads != 1 {
		t.Fatalf("caddy reloads = %d", reloads)
	}
}

// Catches: a 30-day route leaf being left in place after it has entered the
// renewal window, or a still-valid leaf being reissued on every activate.
func TestRouteCertRenewsNearExpiry(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	const host = "wepwawet-proof.example.net"
	writeTestLeaf(t, caddyDir, host, time.Now().Add(time.Hour))
	issuer := &fakeIssuer{}
	pub := target.Publisher{
		Issuer:      issuer,
		CaddyDir:    caddyDir,
		BindIP:      "100.64.0.21",
		RenewWindow: 24 * time.Hour,
		Reload:      func() error { return nil },
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: "ffffffffffffffffffffffffffffffffffffffff", Deployment: "wepwawet-proof", Unit: "alder",
	}}
	var bundle target.Bundle
	json.Unmarshal([]byte(proofBundle("ffffffffffffffffffffffffffffffffffffffff")), &bundle)
	bundle.Routes = []target.Route{{Service: "proof", Endpoint: "web", Host: host, Exposure: "private"}}
	payload, _ := json.Marshal(bundle)
	if status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub); err != nil || status != "succeeded" {
		t.Fatalf("near-expiry activate: %s %s %v", status, result, err)
	}
	if issuer.signs != 1 {
		t.Fatalf("near-expiry cert was not renewed, signs=%d", issuer.signs)
	}

	writeTestLeaf(t, caddyDir, host, time.Now().Add(30*24*time.Hour))
	fresh := &fakeIssuer{}
	pub.Issuer = fresh
	if status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub); err != nil || status != "succeeded" {
		t.Fatalf("valid activate: %s %s %v", status, result, err)
	}
	if fresh.signs != 0 {
		t.Fatalf("valid cert was reissued, signs=%d", fresh.signs)
	}
}

// Catches: persisted route leaves never being reconsidered until an operator
// re-runs activation.
func TestRenewLocalRoutes(t *testing.T) {
	dir := t.TempDir()
	const host = "wepwawet-proof.example.net"
	writeTestLeaf(t, dir, host, time.Now().Add(30*24*time.Hour))
	fresh := &fakeIssuer{}
	if err := target.RenewLocalRoutes(target.Publisher{
		Issuer: fresh, CaddyDir: dir, BindIP: "100.64.0.21",
		Reload: func() error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if fresh.signs != 0 {
		t.Fatalf("fresh leaf was re-signed, signs=%d", fresh.signs)
	}
	writeTestLeaf(t, dir, host, time.Now().Add(time.Hour))
	near := &fakeIssuer{}
	if err := target.RenewLocalRoutes(target.Publisher{
		Issuer: near, CaddyDir: dir, BindIP: "100.64.0.21",
		RenewWindow: 24 * time.Hour,
		Reload:      func() error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if near.signs != 1 {
		t.Fatalf("near-expiry leaf was not renewed, signs=%d", near.signs)
	}
}

func homepageBundle(sha string) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "homepage",
		Unit:       "alder",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:        "homepage",
			Image:       "git.example.com/nostreka/homepage-deployment/homepage@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 3000}},
			Healthcheck: true,
		}},
		Document: "services: {}\n",
		Routes: []target.Route{{Service: "homepage", Endpoint: "web",
			Host: "portal.example.net", Exposure: "private"}},
	})
	return string(body)
}

// Catches: activating a second private route on the same target replacing the
// first Caddy fragment, so the earlier hostname disappears from Caddy.
func TestPublishRouteKeepsExistingFragment(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	if err := os.MkdirAll(caddyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caddyDir, "app.caddy"), []byte("stale single-file layout\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	pub := target.Publisher{
		Issuer:   &fakeIssuer{},
		CaddyDir: caddyDir,
		BindIP:   "100.64.0.21",
		Reload:   func() error { return nil },
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: "1111111111111111111111111111111111111111", Deployment: "wepwawet-proof", Unit: "alder",
	}}
	var proof target.Bundle
	json.Unmarshal([]byte(proofBundle("1111111111111111111111111111111111111111")), &proof)
	proof.Routes = []target.Route{{Service: "proof", Endpoint: "web",
		Host: "wepwawet-proof.example.net", Exposure: "private"}}
	payload, _ := json.Marshal(proof)
	if status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub); err != nil || status != "succeeded" {
		t.Fatalf("proof activate: %s %s %v", status, result, err)
	}

	rt.state = target.UnitState{}
	rt.afterUp = target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c2",
		SHA: "2222222222222222222222222222222222222222", Deployment: "homepage", Unit: "alder",
	}
	if status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, homepageBundle("2222222222222222222222222222222222222222"), pub); err != nil || status != "succeeded" {
		t.Fatalf("homepage activate: %s %s %v", status, result, err)
	}

	proofFrag, err := os.ReadFile(filepath.Join(caddyDir, "wepwawet-proof.example.net.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	homeFrag, err := os.ReadFile(filepath.Join(caddyDir, "portal.example.net.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(proofFrag), "wepwawet-proof.example.net") {
		t.Fatalf("proof fragment lost:\n%s", proofFrag)
	}
	if !strings.Contains(string(homeFrag), "portal.example.net") {
		t.Fatalf("homepage fragment lost:\n%s", homeFrag)
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "app.caddy")); !os.IsNotExist(err) {
		t.Fatal("legacy app.caddy still present")
	}
}

// Catches: a public route losing an alias from its site block, being bound to
// the Tailnet address instead of the node's public ingress, or being published
// with the private PKI `tls` pair, none of which can serve publicly trusted
// traffic for every declared name.
func TestPublishPublicRouteServesAliasesOnPublicIngress(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	issuer := &fakeIssuer{}
	pub := target.Publisher{
		Issuer:     issuer,
		CaddyDir:   caddyDir,
		BindIP:     "100.64.0.23",
		PublicBind: []string{"10.20.0.10", "2001:db8:403:3956::10"},
		Reload:     func() error { return nil },
	}
	const sha = "3333333333333333333333333333333333333333"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: sha, Deployment: "jamie-site", Unit: "production",
	}}
	b := target.Bundle{
		Deployment: "jamie-site",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:        "site",
			Image:       "git.example.com/jamie/site/image@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 3000}},
			Healthcheck: true,
		}},
		Document: "services: {}\n",
		Routes: []target.Route{{Service: "site", Endpoint: "web", Host: "jamie.example",
			Aliases: []string{"portfolio.example", "www.portfolio.example"}, Exposure: "public"}},
	}
	payload, _ := json.Marshal(b)
	ports := &memPorts{}
	status, result, err := target.ActivateRoute(rt, ports, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("public activate: %s %s %v", status, result, err)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "jamie.example.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(fragment), "jamie.example, portfolio.example, www.portfolio.example {") {
		t.Fatalf("aliases are not served from one site block:\n%s", fragment)
	}
	if !strings.Contains(string(fragment), "bind 10.20.0.10 2001:db8:403:3956::10") ||
		strings.Contains(string(fragment), "100.64.0.23") {
		t.Fatalf("public route is not bound to the public ingress:\n%s", fragment)
	}
	if strings.Contains(string(fragment), "tls ") || issuer.signs != 0 {
		t.Fatalf("public route used the private PKI, signs=%d:\n%s", issuer.signs, fragment)
	}
	if !strings.Contains(result, `"aliases":["portfolio.example","www.portfolio.example"]`) {
		t.Fatalf("result lost the route aliases: %s", result)
	}
	// Swapping names must replace the Caddy file without withdrawing either hostname.
	b.Routes[0].Host, b.Routes[0].Aliases[0] = b.Routes[0].Aliases[0], b.Routes[0].Host
	b.DesiredSHA = strings.Repeat("4", 40)
	rt.afterUp.SHA = b.DesiredSHA
	payload, _ = json.Marshal(b)
	status, result, err = target.ActivateRoute(rt, ports, dir, string(payload), pub)
	if err != nil || status != "succeeded" || strings.Contains(result, `"withdrawn":["`) {
		t.Fatalf("canonical swap: %s %s %v", status, result, err)
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "jamie.example.caddy")); !os.IsNotExist(err) {
		t.Fatal("old canonical fragment still serves the same hostnames")
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "portfolio.example.caddy")); err != nil {
		t.Fatal(err)
	}
}

// Catches: a public wildcard losing its site address, gaining a tls or on-demand
// directive that would issue (and publicly log) one certificate per secret name
// instead of leaving the wildcard to Caddy's configured issuer, or its fragment
// surviving withdrawal and retirement.
func TestPublicWildcardRouteLifecycle(t *testing.T) {
	const wildcard = "*.link.example.org"
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	issuer := &fakeIssuer{}
	pub := target.Publisher{Issuer: issuer, CaddyDir: caddyDir, PublicBind: []string{"10.20.0.10"},
		Reload: func() error { return nil }}
	ports := &memPorts{}
	rt := &fakeRuntime{afterUp: target.UnitState{Present: true, Health: "healthy", ContainerID: "c1",
		Deployment: "connect", Unit: "shared"}}
	bundle := target.Bundle{Deployment: "connect", Unit: "shared", Document: "services: {}\n",
		Services: []target.Service{{Name: "portal", Healthcheck: true,
			Image:     "git.example.com/nostreka/ai/portal@sha256:" + strings.Repeat("b", 64),
			Endpoints: []target.Endpoint{{Name: "http", Protocol: "http", ContainerPort: 3000}}}}}
	activate := func(sha, host string, aliases ...string) string {
		t.Helper()
		bundle.DesiredSHA = strings.Repeat(sha, 40)
		rt.afterUp.SHA = bundle.DesiredSHA
		bundle.Routes = []target.Route{{Service: "portal", Endpoint: "http", Host: host, Aliases: aliases, Exposure: "public"}}
		payload, _ := json.Marshal(bundle)
		status, result, err := target.ActivateRoute(rt, ports, dir, string(payload), pub)
		if err != nil || status != "succeeded" {
			t.Fatalf("activate %s: %s %s %v", host, status, result, err)
		}
		return result
	}
	fragment := func(host, addresses string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(caddyDir, host+".caddy"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if !strings.HasPrefix(text, addresses+" {") || strings.Contains(text, "tls") ||
			strings.Contains(text, "on_demand") || strings.Contains(text, "log") || issuer.signs != 0 {
			t.Fatalf("wildcard fragment, signs=%d:\n%s", issuer.signs, text)
		}
	}
	activate("1", "ai.example.com", wildcard)
	fragment("ai.example.com", "ai.example.com, "+wildcard)
	if result := activate("2", "ai.example.com"); !strings.Contains(result, `"withdrawn":["`+wildcard+`"]`) {
		t.Fatalf("dropped wildcard alias is not withdrawn: %s", result)
	}
	activate("3", wildcard)
	fragment(wildcard, wildcard)

	lifecycle, _ := json.Marshal(target.Lifecycle{Deployment: "connect", Unit: "shared", RouteHosts: bundle.RouteHosts()})
	if status, result, err := target.RetireHostRoutes(dir, string(lifecycle), pub); err != nil || status != target.StatusSucceeded {
		t.Fatalf("retire: %s %s %v", status, result, err)
	}
	if _, err := os.Stat(filepath.Join(caddyDir, wildcard+".caddy")); !os.IsNotExist(err) {
		t.Fatalf("wildcard fragment remains after retirement: %v", err)
	}
}

// Catches: an h2c route rendered as a plain HTTP reverse_proxy, so a cleartext
// HTTP/2 backend is spoken as HTTP/1.1.
func TestPublishH2CRouteUsesH2CUpstream(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	pub := target.Publisher{
		CaddyDir:   caddyDir,
		PublicBind: []string{"10.20.0.10"},
		Reload:     func() error { return nil },
	}
	const sha = "4444444444444444444444444444444444444444"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: sha, Deployment: "iam-proof", Unit: "production",
	}}
	payload, _ := json.Marshal(target.Bundle{
		Deployment: "iam-proof",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:        "api",
			Image:       "git.example.com/nostreka/example/image@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "h2c", ContainerPort: 8080}},
			Healthcheck: true,
		}},
		Document: "services: {}\n",
		Routes: []target.Route{{Service: "api", Endpoint: "web", Host: "iam.example",
			Exposure: "public", Protocol: "h2c"}},
	})
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("h2c activate: %s %s %v", status, result, err)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "iam.example.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fragment), "reverse_proxy h2c://127.0.0.1:") {
		t.Fatalf("h2c route did not use the h2c upstream:\n%s", fragment)
	}
	if strings.Contains(string(fragment), "reverse_proxy 127.0.0.1:") {
		t.Fatalf("h2c route fell back to HTTP/1.1:\n%s", fragment)
	}
	for _, header := range []string{"X-Wepwawet-Caller", "X-Wepwawet-Grant", "X-Wepwawet-Capabilities"} {
		if !strings.Contains(string(fragment), "header_up -"+header) {
			t.Fatalf("ordinary ingress did not strip forgeable grant header %s:\n%s", header, fragment)
		}
	}
}

// Catches: a path-scoped private tls:public host emitting a bare tls
// directive or a Nostreka leaf, stripping the login prefix, or proxying
// h2c without dropping TE.
func TestPublishPathScopedPrivatePublicTLS(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	issuer := &fakeIssuer{}
	pub := target.Publisher{
		Issuer:   issuer,
		CaddyDir: caddyDir,
		BindIP:   "100.64.0.21",
		Reload:   func() error { return nil },
	}
	const sha = "5555555555555555555555555555555555555555"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: sha, Deployment: "nostreka-zitadel", Unit: "production",
	}}
	payload, _ := json.Marshal(target.Bundle{
		Deployment: "nostreka-zitadel",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{
			{Name: "backend", Image: "git.example.com/nostreka/zitadel/zitadel@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Endpoints: []target.Endpoint{{Name: "api", Protocol: "h2c", ContainerPort: 8080}}, Healthcheck: true},
			{Name: "login", Image: "git.example.com/nostreka/zitadel/zitadel-login@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				Endpoints: []target.Endpoint{{Name: "http", Protocol: "http", ContainerPort: 3000}}, Healthcheck: true},
		},
		Document: "services: {}\n",
		Routes: []target.Route{
			{Service: "login", Endpoint: "http", Host: "id.example.net", Exposure: "private",
				Protocol: "http", Path: "/ui/v2/login", TLS: "public"},
			{Service: "backend", Endpoint: "api", Host: "id.example.net", Exposure: "private",
				Protocol: "h2c", TLS: "public"},
		},
	})
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "id.example.net.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(fragment)
	switch {
	case !strings.Contains(body, "bind 100.64.0.21"):
		t.Fatalf("did not bind the mesh address:\n%s", body)
	case strings.Contains(body, ".crt") || strings.Contains(body, ".key") || issuer.signs != 0:
		t.Fatalf("tls:public used the private PKI, signs=%d:\n%s", issuer.signs, body)
	case strings.Contains(body, "\ttls\n") || strings.Contains(body, "\ttls "):
		t.Fatalf("tls:public emitted a tls directive:\n%s", body)
	case !strings.Contains(body, "handle /ui/v2/login*"):
		t.Fatalf("login prefix was not dispatched:\n%s", body)
	case strings.Contains(body, "handle_path") || strings.Contains(body, "uri strip_prefix"):
		t.Fatalf("prefix was rewritten:\n%s", body)
	case !strings.Contains(body, "reverse_proxy h2c://127.0.0.1:") || !strings.Contains(body, "header_up -TE"):
		t.Fatalf("h2c upstream dropped TE handling:\n%s", body)
	case !strings.Contains(body, "\t\t\tstream_close_delay "):
		t.Fatalf("a reload of any route would close this one's WebSockets:\n%s", body)
	case strings.Index(body, "handle /ui/v2/login*") > strings.Index(body, "handle {"):
		t.Fatalf("pathless handle preceded the login prefix:\n%s", body)
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "id.example.net.crt")); !os.IsNotExist(err) {
		t.Fatal("tls:public left a Nostreka certificate on disk")
	}
}

// Catches: site addresses taken from the first allocated binding instead of
// the pathless remainder, so a shared-host public site publishes the wrong
// alias set.
func TestPublishPathScopedPublicUsesPathlessAliases(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	pub := target.Publisher{
		CaddyDir:   caddyDir,
		PublicBind: []string{"10.20.0.10"},
		Reload:     func() error { return nil },
	}
	const sha = "6666666666666666666666666666666666666666"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1",
		SHA: sha, Deployment: "jamie-site", Unit: "production",
	}}
	payload, _ := json.Marshal(target.Bundle{
		Deployment: "jamie-site",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{
			{Name: "backend", Image: "git.example.com/jamie/site/image@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Endpoints: []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}}, Healthcheck: true},
			{Name: "login", Image: "git.example.com/jamie/site/login@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				Endpoints: []target.Endpoint{{Name: "http", Protocol: "http", ContainerPort: 3000}}, Healthcheck: true},
		},
		Document: "services: {}\n",
		Routes: []target.Route{
			{Service: "login", Endpoint: "http", Host: "jamie.example",
				Aliases: []string{"wrong.example"}, Exposure: "public", Path: "/ui/v2/login"},
			{Service: "backend", Endpoint: "web", Host: "jamie.example",
				Aliases: []string{"portfolio.example"}, Exposure: "public"},
		},
	})
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "jamie.example.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(fragment)
	if !strings.HasPrefix(body, "jamie.example, portfolio.example {") {
		t.Fatalf("site addresses did not come from the pathless binding:\n%s", body)
	}
	if strings.Contains(body, "wrong.example") {
		t.Fatalf("path binding aliases leaked into the site block:\n%s", body)
	}
}
