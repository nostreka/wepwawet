package sshpolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Catches: a disposable host silently falling back to an unclassified or
// wider SSH trust path because the catalog omitted or misspelled its signer.
func TestParseRequiresClosedHostSigner(t *testing.T) {
	valid := []byte(`revision: 2
hosts:
  birch:
    canonical_name: birch.example.net
    signer: wepwawet-online
    tailnet_ipv4: 100.64.0.16
    user: recovery
    port: 22
`)
	if _, err := Parse(valid); err != nil {
		t.Fatal(err)
	}
	pinned := []byte(`revision: 2
hosts:
  router-a:
    canonical_name: cabin-router-f13b.example.net
    signer: pinned
    tailnet_ipv4: 100.64.0.27
    user: root
    port: 22
    routes:
      lan: {hostname: 192.168.50.2, port: 22}
`)
	if _, err := Parse(pinned); err != nil {
		t.Fatal(err)
	}
	for _, signer := range []string{"", "online", "wepwawet-online-wildcard"} {
		raw := []byte(string(valid))
		if signer == "" {
			raw = []byte(`revision: 2
hosts:
  birch:
    canonical_name: birch.example.net
    tailnet_ipv4: 100.64.0.16
    user: recovery
    port: 22
`)
		} else {
			raw = []byte(`revision: 2
hosts:
  birch:
    canonical_name: birch.example.net
    signer: ` + signer + `
    tailnet_ipv4: 100.64.0.16
    user: recovery
    port: 22
`)
		}
		if _, err := Parse(raw); err == nil {
			t.Fatalf("signer %q was accepted", signer)
		}
	}
}

// Catches: a not-yet-enrolled disposable guest being blocked from exact-name
// host-certificate issuance because Headscale has not assigned its address yet.
func TestParseAllowsOnlineHostBeforeTailnetEnrollment(t *testing.T) {
	online := []byte(`revision: 3
hosts:
  sequoia:
    canonical_name: sequoia.example.net
    signer: wepwawet-online
    user: recovery
    port: 22
`)
	if _, err := Parse(online); err != nil {
		t.Fatal(err)
	}
	offline := []byte(`revision: 3
hosts:
  aspen:
    canonical_name: aspen.example.net
    signer: offline
    user: root
    port: 22
`)
	if _, err := Parse(offline); err == nil {
		t.Fatal("offline host without a Tailnet address was accepted")
	}
}

// Catches: misspelling appliance authentication silently selecting the fleet
// credential instead, or losing the dedicated-key requirement on persistence.
func TestDedicatedDeviceAuthentication(t *testing.T) {
	raw := `revision: 9
hosts:
  cabin-haos:
    canonical_name: cabin-haos.example.net
    signer: pinned
    authentication: dedicated-key
    tailnet_ipv4: 100.64.0.11
    user: root
    port: 22222
`
	doc, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if doc.DeviceHosts()["cabin-haos"] != "cabin-haos.example.net" {
		t.Fatal("device authentication lost")
	}
	if _, err := Parse([]byte(strings.Replace(raw, "dedicated-key", "dedicated", 1))); err == nil {
		t.Fatal("unknown authentication accepted")
	}
	cert, err := Parse([]byte(strings.Replace(raw, "dedicated-key", "certificate", 1)))
	if err != nil || len(cert.DeviceHosts()) != 0 || doc.Digest() == cert.Digest() {
		t.Fatal("authentication change is not represented in policy identity")
	}
}

// Catches: a commented CA producing invalid known_hosts, or a GUI credential
// exposing another owner, signer group, or wildcard alias.
func TestComputerUseConfigContainsOnlyOwnedExplicitHosts(t *testing.T) {
	_, offlinePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, onlinePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offline, err := ssh.NewSignerFromKey(offlinePrivate)
	if err != nil {
		t.Fatal(err)
	}
	online, err := ssh.NewSignerFromKey(onlinePrivate)
	if err != nil {
		t.Fatal(err)
	}
	offlineKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(offline.PublicKey())))
	onlineKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(online.PublicKey())))
	doc := Document{Revision: 10, HostAuthorities: HostAuthorities{
		Offline: offlineKey + " Nostreka SSH Host CA 2026", WepwawetOnline: onlineKey + " Wepwawet online Host CA",
	}, Hosts: map[string]Host{
		"elder": {CanonicalName: "elder.example.net", Signer: SignerWepwawetOnline, TailnetIPv4: "100.64.0.9", User: "jdoe", Port: 22,
			ComputerUse: &ComputerUse{Owner: "jamie", User: "jdoe"}},
		"juniper": {CanonicalName: "juniper.example.net", Signer: SignerOffline, TailnetIPv4: "100.64.0.12", User: "jamie", Port: 22,
			ComputerUse: &ComputerUse{Owner: "jamie", User: "jamie"}},
		"aspen": {CanonicalName: "aspen.example.net", Signer: SignerOffline, TailnetIPv4: "100.64.0.2", User: "jamie", Port: 22},
		"foreign": {CanonicalName: "foreign.example.net", Signer: SignerOffline, TailnetIPv4: "100.64.0.3", User: "other", Port: 22,
			ComputerUse: &ComputerUse{Owner: "other", User: "other"}},
	}}
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	config := doc.RenderComputerUseClientConfig("jamie")
	for _, expected := range []string{"Host elder elder.example.net", "Host juniper juniper.example.net"} {
		if !strings.Contains(config, expected) {
			t.Fatalf("config lacks %q:\n%s", expected, config)
		}
	}
	for _, excluded := range []string{"aspen", "foreign", "Host *"} {
		if strings.Contains(config, excluded) {
			t.Fatalf("config contains excluded host %q:\n%s", excluded, config)
		}
	}
	knownHosts := doc.RenderComputerUseKnownHosts("jamie")
	for _, expected := range []string{
		"@cert-authority juniper.example.net " + offlineKey,
		"@cert-authority elder.example.net " + onlineKey,
	} {
		if !strings.Contains(knownHosts, expected) {
			t.Fatalf("known_hosts lacks %q:\n%s", expected, knownHosts)
		}
	}
	if strings.Contains(knownHosts, "aspen") || strings.Contains(knownHosts, "foreign") {
		t.Fatalf("known_hosts widened beyond the owner's GUI targets:\n%s", knownHosts)
	}
	if strings.Contains(knownHosts, "Host CA") {
		t.Fatalf("known_hosts retained multiword CA comments:\n%s", knownHosts)
	}
	for _, line := range strings.Split(strings.TrimSpace(knownHosts), "\n") {
		if _, _, _, _, _, err := ssh.ParseKnownHosts([]byte(line)); err != nil {
			t.Fatalf("rendered known_hosts is not parseable: %v\n%s", err, knownHosts)
		}
	}
}

// Catches: a personal account shared by two people, access from a device that
// was never approved, an unverifiable destination, or an ambiguous alias.
func TestPersonalPolicyRejectsAmbiguousAccess(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	build := func(change func(elm, macbook *Host)) error {
		elm := Host{CanonicalName: "elm.example.net", Signer: SignerOffline, TailnetIPv4: "100.64.0.33", User: "jamie", Port: 22022,
			Personal: []Personal{{Owner: "lee", User: "lee", From: []string{"macbook"},
				Source: &PersonalSource{Target: "hickory-b", Executor: "lee"}}}}
		macbook := Host{CanonicalName: "macbook.example.net", Signer: SignerOffline, TailnetIPv4: "100.64.0.32", User: "leedoe", Port: 22,
			Personal: []Personal{{Owner: "lee", User: "leedoe",
				Source: &PersonalSource{Target: "macbook", Executor: "leedoe"}}}}
		change(&elm, &macbook)
		return Document{Revision: 1, HostAuthorities: HostAuthorities{Offline: string(ssh.MarshalAuthorizedKey(ca.PublicKey()))},
			Hosts: map[string]Host{"elm": elm, "macbook": macbook}}.Validate()
	}
	if err := build(func(_, _ *Host) {}); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(elm, macbook *Host){
		"one account": func(elm, _ *Host) {
			elm.Personal = append(elm.Personal, Personal{Owner: "erin", User: "lee"})
		},
		"no source of the same owner": func(_, macbook *Host) { macbook.Personal[0].Owner = "erin" },
		"has no source":               func(_, macbook *Host) { macbook.Personal[0].Source = nil },
		"each other host once":        func(elm, _ *Host) { elm.Personal[0].From = []string{"elm"} },
		"published Host CA":           func(elm, _ *Host) { elm.Signer = SignerPinned },
		"same personal alias":         func(elm, _ *Host) { elm.Personal[0].Alias = "macbook" },
		"same personal source": func(elm, macbook *Host) {
			elm.Personal[0].Source = macbook.Personal[0].Source
		},
	} {
		if err := build(change); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
