package machine_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/sshbinding"
	"github.com/nostreka/wepwawet/internal/sshcredential"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/crypto/ssh"
)

// sshCA signs like the OpenBao role. Its short lifetime puts every
// certificate straight into the renewal window.
type sshCA struct {
	fakeAuthority
	signer ssh.Signer
	serial uint64
}

func (a *sshCA) SignSSHUserKey(_ context.Context, publicKey, keyID, binding, owner, _ string) (authority.SignedSSHCertificate, error) {
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return authority.SignedSSHCertificate{}, err
	}
	a.serial++
	cert := &ssh.Certificate{Key: public, Serial: a.serial, CertType: ssh.UserCert, KeyId: keyID,
		ValidPrincipals: []string{contract.PersonalSSHPrincipal(owner, keyID)},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
	if err := cert.SignCert(rand.Reader, a.signer); err != nil {
		return authority.SignedSSHCertificate{}, err
	}
	return authority.SignedSSHCertificate{SignedKey: string(ssh.MarshalAuthorizedKey(cert)), Serial: "1"}, nil
}

type executorTransport struct {
	handler          http.Handler
	target, executor string
}

func (e executorTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request.TLS = executorRequest(request.Method, "/", e.target, e.executor, "").TLS
	recorder := httptest.NewRecorder()
	e.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

// Catches: one person's device receiving another person's identity or hosts,
// an executor signing without policy approval for its exact person, device and
// OS account, an executor that cannot hold the profile being reported live or
// retried forever, renewal changing the identity, or a withdrawn device
// renewing its certificate.
func TestPersonalSSHFollowsTheApprovedDevices(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	newCA := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}

	type device struct{ target, executor, user, owner string }
	server := device{"hickory-b", "lee", "lee", "lee"}
	macbook := device{"macbook-lee", "leedoe", "leedoe", "lee"}
	erinLaptop := device{"laptop-erin", "erin", "erin", "erin"}
	erinServer := device{"hickory-b", "erin", "erin", "erin"}     // may only receive
	foreign := device{"hickory-b", "dana", "dana", "lee"}         // names somebody else
	otherAccount := device{"hickory-b", "tara", "shared", "tara"} // runs as another OS account
	devices := []device{server, macbook, erinLaptop, erinServer, foreign, otherAccount}
	approved := []device{server, macbook, erinLaptop}

	var credentials []store.CredentialBinding
	for _, d := range devices {
		if _, err := database.TargetByID(d.target); err != nil {
			if err := database.CreateTarget(d.target, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := database.CreateExecutor(d.target, d.executor, store.KindUserLinux, d.user, []string{store.CapabilityAgentInstallation}); err != nil {
			t.Fatal(err)
		}
		if err := database.MarkExecutorEnrolled(d.target, d.executor, "serial-"+d.target+d.executor, "2099-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		credentials = append(credentials, store.CredentialBinding{Name: d.executor + "-" + d.target, Binding: contract.BindingSSHPersonal,
			Owner: d.owner, TargetID: d.target, ExecutorID: d.executor, State: store.InstallationActive})
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 91,
		ProjectPath: "nostreka/agent-platform/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: attached.DeploymentID,
		CommitSHA: "one", DocumentSHA: "one", Detail: `{}`, Credentials: credentials}, nil); err != nil {
		t.Fatal(err)
	}

	source := func(target, executor string) *sshpolicy.PersonalSource {
		return &sshpolicy.PersonalSource{Target: target, Executor: executor}
	}
	policy := sshpolicy.Document{Revision: 1,
		HostAuthorities: sshpolicy.HostAuthorities{Offline: string(ssh.MarshalAuthorizedKey(newCA().PublicKey()))},
		Hosts: map[string]sshpolicy.Host{
			"elm": {CanonicalName: "elm.example.net", Signer: sshpolicy.SignerOffline, TailnetIPv4: "100.64.0.33", User: "jamie", Port: 22022,
				Personal: []sshpolicy.Personal{
					{Owner: "lee", User: "lee", Alias: "hickory", Source: source("hickory-b", "lee"), From: []string{"macbook-lee"}},
					{Owner: "erin", User: "erin", Source: source("hickory-b", "erin"), From: []string{"laptop-erin"}},
					{Owner: "tara", User: "tara", Source: source("hickory-b", "tara")},
				}},
			"macbook-lee": {CanonicalName: "macbook-lee.example.net", Signer: sshpolicy.SignerOffline, TailnetIPv4: "100.64.0.32", User: "leedoe", Port: 22,
				Personal: []sshpolicy.Personal{{Owner: "lee", User: "leedoe", Alias: "macbook", Source: source("macbook-lee", "leedoe"), From: []string{"elm"}}}},
			"laptop-erin": {CanonicalName: "laptop-erin.example.net", Signer: sshpolicy.SignerOffline, TailnetIPv4: "100.64.0.40", User: "erin", Port: 22,
				Personal: []sshpolicy.Personal{{Owner: "erin", User: "erin", Source: source("laptop-erin", "erin")}}},
			"desktop-tara": {CanonicalName: "desktop-tara.example.net", Signer: sshpolicy.SignerOffline, TailnetIPv4: "100.64.0.41", User: "tara", Port: 22,
				Personal: []sshpolicy.Personal{{Owner: "tara", User: "tara", From: []string{"elm"}}}},
		}}
	apply := func(commit string) {
		t.Helper()
		if _, err := database.ApplySSHPolicyCatalog(policy, strings.Repeat(commit, 40)); err != nil {
			t.Fatal(err)
		}
	}
	apply("a")

	handler := machine.New(database, &sshCA{signer: newCA()}, slog.New(slog.DiscardHandler)).Handler()
	controller := sshbinding.NewController(database)
	reconcile := func(force bool) {
		t.Helper()
		if err := controller.Reconcile(t.Context(), force); err != nil {
			t.Fatal(err)
		}
	}
	homes := map[device]string{}
	for _, d := range devices {
		homes[d] = t.TempDir()
	}
	client := func(d device) *http.Client {
		return &http.Client{Transport: executorTransport{handler, d.target, d.executor}}
	}
	ensure := func(d device) (store.SSHCredentialObservation, error) {
		return sshcredential.Ensure(t.Context(), client(d), "http://wepwawet", homes[d], d.target, d.executor,
			contract.BindingSSHPersonal, d.owner, policy.Digest())
	}
	finish := func(d device, step store.Step, status string, result any) {
		t.Helper()
		raw, _ := json.Marshal(result)
		if err := database.CompleteStepForExecutor(d.target, d.executor, step.OperationID, step.StepKey, status, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	file := func(d device, name string) string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(homes[d], ".config/wepwawet/bindings/ssh-personal", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}

	reconcile(false)
	for _, d := range devices {
		step, err := database.ClaimNextExecutorStep(d.target, d.executor)
		if !slices.Contains(approved, d) {
			if err == nil {
				t.Fatalf("unapproved %+v received %s", d, step.Type)
			}
			if _, err := ensure(d); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
				t.Fatalf("unapproved %+v asked for a certificate: %v", d, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("approved %+v: %v", d, err)
		}
		if d == macbook {
			// An executor older than this profile refuses the certificate.
			finish(d, step, store.StatusFailed, map[string]string{"error": "unsupported SSH credential profile"})
			if binding, err := database.SSHSubjectBinding(d.target, d.executor, contract.BindingSSHPersonal); err != nil || binding.Usable(time.Now()) {
				t.Fatalf("older executor reported usable: %+v %v", binding, err)
			}
			reconcile(false)
			if step, err := database.ClaimNextExecutorStep(d.target, d.executor); err == nil {
				t.Fatalf("older executor was asked again: %+v", step)
			}
			reconcile(true)
			if step, err = database.ClaimNextExecutorStep(d.target, d.executor); err != nil {
				t.Fatalf("updated executor was not asked: %v", err)
			}
		}
		observed, err := ensure(d)
		if err != nil {
			t.Fatal(err)
		}
		want := "nostreka-personal." + d.owner + "." + d.executor + "@" + d.target
		if observed.Principal != want || observed.Permissions != "permit-pty" {
			t.Fatalf("%+v received %+v", d, observed)
		}
		finish(d, step, store.StatusSucceeded, observed)
		if binding, err := database.SSHSubjectBinding(d.target, d.executor, contract.BindingSSHPersonal); err != nil || !binding.Usable(time.Now()) {
			t.Fatalf("binding %+v err=%v", binding, err)
		}
	}
	for d, want := range map[device]string{
		server:     "Host macbook\n  HostName macbook-lee.example.net\n  User leedoe\n  Port 22\n",
		macbook:    "Host hickory\n  HostName elm.example.net\n  User lee\n  Port 22022\n",
		erinLaptop: "Host elm\n  HostName elm.example.net\n  User erin\n  Port 22022\n",
	} {
		config, trust := file(d, "current/ssh_config"), file(d, "current/known_hosts")
		if !strings.HasPrefix(config, want) || strings.Count(config, "Host ") != 1 || strings.Count(trust, "example.net") != 1 {
			t.Fatalf("%+v config:\n%s\ntrust:\n%s", d, config, trust)
		}
		for _, line := range []string{"StrictHostKeyChecking yes", "ForwardAgent no", "IdentityAgent none", "UserKnownHostsFile ", "GlobalKnownHostsFile /dev/null"} {
			if !strings.Contains(config, "\n  "+line) {
				t.Fatalf("%+v config lacks %q:\n%s", d, line, config)
			}
		}
	}

	key, certificate := file(server, "id_ed25519"), file(server, "current/id_ed25519-cert.pub")
	renew := func(d device) (bool, error) {
		return sshcredential.RenewIfNeeded(t.Context(), client(d), "http://wepwawet", homes[d], d.target, d.executor, contract.BindingSSHPersonal, "")
	}
	if renewed, err := renew(server); err != nil || !renewed {
		t.Fatalf("renewed=%t err=%v", renewed, err)
	}
	observed, err := sshcredential.ObserveCertificate(homes[server], contract.BindingSSHPersonal)
	if err != nil || observed.Principal != "nostreka-personal.lee.lee@hickory-b" ||
		file(server, "id_ed25519") != key || file(server, "current/id_ed25519-cert.pub") == certificate {
		t.Fatalf("renewal changed the identity or kept the certificate: %+v %v", observed, err)
	}

	// The MacBook is withdrawn as a source and still accepts the server.
	policy.Revision = 2
	policy.Hosts["macbook-lee"].Personal[0].Source = nil
	policy.Hosts["elm"].Personal[0].From = nil
	apply("b")
	if renewed, err := renew(macbook); err == nil || renewed {
		t.Fatalf("withdrawn device renewed: %t %v", renewed, err)
	}
	reconcile(false)
	remove, err := database.ClaimNextExecutorStep(macbook.target, macbook.executor)
	if err != nil || remove.Type != store.OpSSHCredentialRemove {
		t.Fatalf("withdrawal step=%+v err=%v", remove, err)
	}
	if err := sshcredential.Remove(homes[macbook], contract.BindingSSHPersonal); err != nil {
		t.Fatal(err)
	}
	var requested store.SSHCredentialStep
	if err := json.Unmarshal([]byte(remove.Payload), &requested); err != nil {
		t.Fatal(err)
	}
	finish(macbook, remove, store.StatusSucceeded, store.SSHCredentialResult{Binding: requested.Binding, PolicyDigest: requested.PolicyDigest, Removed: true})
	if step, err := database.ClaimNextExecutorStep(server.target, server.executor); err != nil || step.Type != store.OpSSHCredentialMaterialize {
		t.Fatalf("the remaining direction was not refreshed: %+v %v", step, err)
	}
	if _, err := ensure(server); err != nil {
		t.Fatal(err)
	}
}
