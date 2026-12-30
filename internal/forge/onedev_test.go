package forge_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/forge"
)

// Catches: OneDev 16.9 rejecting version and revision-file reads during
// platform inspection and deployment acceptance, including escaped paths.
func TestOneDev169ReadEndpoints(t *testing.T) {
	const revision = "feature/ci & readiness"
	const path = "config/a+b #?.yaml"
	const content = "version: 1\n"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/server/version":
			_ = json.NewEncoder(w).Encode("16.9.8")
		case r.Method == http.MethodGet && r.URL.Path == "/~api/repositories/7/files":
			if r.URL.Query().Get("revision") != revision || r.URL.Query().Get("file") != path {
				t.Errorf("file query = %v", r.URL.Query())
				http.Error(w, "incorrect file query", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"path": path, "base64Content": base64.StdEncoding.EncodeToString([]byte(content)),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	client := forge.New(api.URL, "wepwawet", "test-token")
	if version, err := client.ServerVersion(context.Background()); err != nil || version != "16.9.8" {
		t.Errorf("server version = %q, %v", version, err)
	}
	if got, err := client.File(context.Background(), 7, revision, path); err != nil || string(got) != content {
		t.Fatalf("file = %q, %v", got, err)
	}
}

// Catches: promotion refresh failing against OneDev's description-only POST
// with its raw String body, or duplicate reports creating repeated edits.
func TestSetPullRequestDescription(t *testing.T) {
	description := "old artifact"
	writes := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]string{"description": description})
		case r.Method == http.MethodPost && r.URL.Path == "/~api/pulls/42/description":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("description body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			description = string(body)
			writes++
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	client := forge.New(api.URL, "wepwawet", "test-token")
	want := "Promotes `api@sha256:new` from product commit `new-source`.\n"
	for i := 0; i < 2; i++ {
		if err := client.SetPullRequestDescription(context.Background(), 0, 42, want); err != nil {
			t.Fatal(err)
		}
	}
	if description != want || writes != 1 {
		t.Fatalf("description = %q, writes = %d; want %q and one write", description, writes, want)
	}
}

// Catches: an immediately mergeable automatic promotion committing a literal
// "null" or empty message, because OneDev reads the merge note as raw text.
func TestSetAutoMergeMergesImmediatelyWithDefaultMessage(t *testing.T) {
	var note string
	merges := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/~api/pulls/42/auto-merge":
			w.WriteHeader(http.StatusNotAcceptable)
		case r.Method == http.MethodGet && r.URL.Path == "/~api/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "title": "Promote api image",
				"sourceBranch": "wepwawet/promote-api", "targetBranch": "main"})
		case r.Method == http.MethodPost && r.URL.Path == "/~api/pulls/42/merge":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("merge body: %v", err)
			}
			note = string(body)
			merges++
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	merged, err := forge.New(api.URL, "wepwawet", "test-token").SetAutoMerge(context.Background(), 0, 42, true)
	if err != nil {
		t.Fatal(err)
	}
	want := "Merges PR #7 from wepwawet/promote-api into main\n\nPromote api image"
	if !merged || merges != 1 || note != want {
		t.Fatalf("merged = %v, merges = %d, note = %q; want one merge with %q", merged, merges, note, want)
	}
}

// Catches confusing the forge ID with its project number, replacing a
// human-edited branch or continuing a refresh after a rejected discard.
func TestPullRequestMetadataAndDiscard(t *testing.T) {
	status := forge.PullRequestStatusOpen
	committer := "Controller"
	const baseCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var discardNote string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/users/me":
			io.WriteString(w, `{"id":3,"name":"wepwawet","fullName":"Controller"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/~api/repositories/52/commits" &&
			r.URL.Query().Get("query") == "since branch(main) until branch(wepwawet/promote-app)":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"parentHashes": []string{strings.Repeat("b", 40)}},
				{"parentHashes": []string{baseCommit}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/~api/repositories/52/commits":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"subject": "Promote app image", "committer": map[string]string{"name": committer},
				"parentHashes": []string{baseCommit}, "fileChanges": []map[string]string{{"oldPath": "deployment.yaml", "newPath": "deployment.yaml"}},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/~api/pulls":
			_ = json.NewEncoder(w).Encode(int64(401))
		case r.Method == http.MethodGet && r.URL.Path == "/~api/pulls/401":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":              401,
				"number":          2,
				"status":          status,
				"sourceProjectId": 52,
				"targetProjectId": 52,
				"sourceBranch":    "wepwawet/promote-app",
				"targetBranch":    "main",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/~api/pulls":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id":              401,
				"submitterId":     3,
				"number":          2,
				"status":          status,
				"sourceProjectId": 52,
				"targetProjectId": 52,
				"sourceBranch":    "wepwawet/promote-app",
				"targetBranch":    "main",
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/~api/pulls/401/discard":
			if status != forge.PullRequestStatusOpen {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			body, _ := io.ReadAll(r.Body)
			discardNote = string(body)
			status = forge.PullRequestStatusDiscarded
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	client := forge.New(api.URL, "wepwawet", "test-token")
	created, err := client.CreatePullRequest(context.Background(), 52, "wepwawet/promote-app", "main",
		"Promote app image", "desc")
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != 401 || created.Number != 2 || created.BaseCommitHash != baseCommit ||
		created.Status != forge.PullRequestStatusOpen {
		t.Fatalf("created pull request = %+v", created)
	}
	found, open, err := client.PullRequest(context.Background(), 52, "jamie/example/deployment",
		"wepwawet/promote-app", "main")
	if err != nil || !open || found.ID != 401 || found.Number != 2 || found.BaseCommitHash != baseCommit {
		t.Fatalf("found pull request = %+v, open=%v, err=%v", found, open, err)
	}
	if err := client.CheckPromotionBranch(t.Context(), 52, baseCommit, "tip", "Promote app image", found); err != nil {
		t.Fatal(err)
	}
	committer = "Another user"
	if err := client.CheckPromotionBranch(t.Context(), 52, baseCommit, "tip", "Promote app image", found); err == nil {
		t.Fatal("foreign commit accepted on a promotion branch")
	}
	if err := client.DiscardPullRequest(context.Background(), 0, 401, "Refreshed onto updated main"); err != nil {
		t.Fatalf("first discard: %v", err)
	}
	if discardNote != "Refreshed onto updated main" {
		t.Fatalf("discard note = %q", discardNote)
	}
	if err := client.DiscardPullRequest(context.Background(), 0, 401, "Refreshed onto updated main"); err == nil {
		t.Fatal("discarding an already-closed pull request succeeded instead of reporting HTTP 406")
	}
}

// Catches: a commit the project lacks, or a query answered with another
// commit, being read as part of the accepted history.
func TestCommitAncestry(t *testing.T) {
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("query") {
		case "until commit(" + second + ")", "since commit(" + first + ") until commit(" + second + ")":
			io.WriteString(w, `[{"hash":"`+second+`","parentHashes":["`+first+`"]}]`)
		case "since commit(" + second + ") until commit(" + first + ")":
			io.WriteString(w, `[]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	client := forge.New(api.URL, "user", "token")
	if parents, err := client.Parents(context.Background(), 52, second); err != nil || len(parents) != 1 || parents[0] != first {
		t.Fatalf("parents = %v, %v", parents, err)
	}
	for _, test := range []struct {
		revision, commit string
		want             bool
	}{{second, first, true}, {first, second, false}, {first, first, true}} {
		if got, err := client.Contains(context.Background(), 52, test.revision, test.commit); err != nil || got != test.want {
			t.Errorf("%s contains %s = %v, %v", test.revision[:1], test.commit[:1], got, err)
		}
	}
	missing := strings.Repeat("c", 40)
	if _, err := client.Contains(context.Background(), 52, second, missing); !errors.Is(err, forge.ErrNotFound) {
		t.Fatalf("missing commit = %v", err)
	}
	if _, err := client.Parents(context.Background(), 52, missing); !errors.Is(err, forge.ErrNotFound) {
		t.Fatalf("missing commit = %v", err)
	}
}

// Catches: promoting an image that another branch, job, pull request or
// parameterized build pushed under the same commit tag, an image replaced
// during verification, or an unreadable forge treated as evidence.
func TestVerifiedRelease(t *testing.T) {
	const (
		commit     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		credential = "publisher-secret"
		packages   = "/~api/packages"
		buildPath  = "/~api/builds/90"
		paramsPath = "/~api/builds/90/params"
		manifest   = "/v2/jamie/app/image/manifests/" + commit
	)
	digest := "sha256:" + strings.Repeat("b", 64)
	type state struct {
		pack, replaced map[string]any // replaced is served after the manifest read
		packs          []any          // overrides pack when set
		build          map[string]any
		params         string
		digest         string
		failPath       string
		failStatus     int
	}
	for _, test := range []struct {
		name    string
		change  func(*state)
		want    bool
		wantErr bool
	}{
		{name: "stable build", change: func(*state) {}, want: true},
		{name: "dev build of same commit", change: func(s *state) {
			s.build["jobName"], s.build["refName"] = "publish-develop", "refs/heads/develop"
		}},
		{name: "beta job on main", change: func(s *state) { s.build["jobName"] = "publish-beta" }},
		{name: "release job on another branch", change: func(s *state) { s.build["refName"] = "refs/heads/beta" }},
		{name: "tag named main", change: func(s *state) { s.build["refName"] = "refs/tags/main" }},
		{name: "pull request build", change: func(s *state) { s.build["requestId"] = 5 }},
		{name: "unreported pull request", change: func(s *state) { delete(s.build, "requestId") }},
		{name: "failed build", change: func(s *state) { s.build["status"] = "FAILED" }},
		{name: "build of another commit", change: func(s *state) { s.build["commitHash"] = strings.Repeat("c", 40) }},
		{name: "build of another project", change: func(s *state) { s.build["projectId"] = 8 }},
		{name: "another build returned", change: func(s *state) { s.build["id"] = 91 }},
		{name: "parameterized build", change: func(s *state) { s.params = `[{"name":"channel","value":"beta"}]` }},
		{name: "null params", change: func(s *state) { s.params = `null` }},
		{name: "no package", change: func(s *state) { s.packs = []any{} }},
		{name: "ambiguous package", change: func(s *state) { s.packs = []any{s.pack, s.pack} }},
		{name: "package of another project", change: func(s *state) { s.pack["projectId"] = 8 }},
		{name: "another package name", change: func(s *state) { s.pack["name"] = "Image" }},
		{name: "another version", change: func(s *state) { s.pack["version"] = commit[:12] }},
		{name: "another package type", change: func(s *state) { s.pack["type"] = "Helm Chart" }},
		{name: "package without build", change: func(s *state) { s.pack["buildId"] = nil }},
		{name: "another digest", change: func(s *state) { s.digest = "sha256:" + strings.Repeat("d", 64) }},
		{name: "no digest header", change: func(s *state) { s.digest = "" }},
		{name: "replaced by dev build", change: func(s *state) { s.replaced["buildId"] = 91 }},
		{name: "republished by same build", change: func(s *state) { s.replaced["publishDate"] = "2026-12-27T22:00:00Z" }},
		{name: "missing manifest", change: func(s *state) { s.failPath, s.failStatus = manifest, 404 }},
		{name: "packages outage", change: func(s *state) { s.failPath, s.failStatus = packages, 503 }, wantErr: true},
		{name: "build outage", change: func(s *state) { s.failPath, s.failStatus = buildPath, 503 }, wantErr: true},
		{name: "params denied", change: func(s *state) { s.failPath, s.failStatus = paramsPath, 403 }, wantErr: true},
		{name: "registry outage", change: func(s *state) { s.failPath, s.failStatus = manifest, 503 }, wantErr: true},
		{name: "outage on second package read", change: func(s *state) { s.replaced = nil }, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			pack := func() map[string]any {
				return map[string]any{"id": 12, "type": "Container Image", "name": "image", "version": commit,
					"publishDate": "2026-12-27T21:00:00Z", "projectId": 7, "buildId": 90}
			}
			s := &state{pack: pack(), replaced: pack(), params: `[]`, digest: digest,
				build: map[string]any{"id": 90, "projectId": 7, "jobName": "publish", "refName": "refs/heads/main",
					"commitHash": commit, "status": "SUCCESSFUL", "requestId": nil}}
			test.change(s)
			resolved := false
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, password, _ := r.BasicAuth()
				if want := map[bool]string{true: credential, false: "test-token"}[r.URL.Path == manifest || r.URL.Path == packages]; password != want {
					t.Errorf("%s used the wrong credential", r.URL.Path)
				}
				if r.URL.Path == s.failPath {
					w.WriteHeader(s.failStatus)
					return
				}
				switch r.Method + " " + r.URL.Path {
				case "GET " + packages:
					query := r.URL.Query()
					if query.Get("query") != `"Project" is "jamie/app" and "Name" is "image" and "Version" is "`+commit+`"` ||
						query.Get("offset") != "0" || query.Get("count") != "2" {
						t.Errorf("package query = %v", query)
					}
					switch {
					case s.packs != nil:
						_ = json.NewEncoder(w).Encode(s.packs)
					case !resolved:
						_ = json.NewEncoder(w).Encode([]any{s.pack})
					case s.replaced == nil:
						w.WriteHeader(http.StatusServiceUnavailable)
					default:
						_ = json.NewEncoder(w).Encode([]any{s.replaced})
					}
				case "GET " + buildPath:
					_ = json.NewEncoder(w).Encode(s.build)
				case "GET " + paramsPath:
					io.WriteString(w, s.params)
				case "HEAD " + manifest:
					resolved = true
					if s.digest != "" {
						w.Header().Set("Docker-Content-Digest", s.digest)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer api.Close()
			got, err := forge.New(api.URL, "wepwawet", "test-token").VerifiedRelease(context.Background(),
				7, "jamie/app", "image", digest, commit, "publish", credential)
			if got != test.want || (err != nil) != test.wantErr {
				t.Fatalf("verified = %v, %v; want %v, error %v", got, err, test.want, test.wantErr)
			}
			if err != nil && (strings.Contains(err.Error(), credential) || strings.Contains(err.Error(), "test-token")) {
				t.Fatal("error exposes a credential")
			}
		})
	}
}

// Catches reporting an open pull request as missing once its branch is gone,
// which would make the controller record the promotion as discarded.
func TestPullRequestSurvivesDeletedSourceBranch(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/~api/pulls/401" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, `{"id":401,"status":"OPEN","sourceProjectId":52,"targetProjectId":52,"sourceBranch":"gone","targetBranch":"main"}`)
	}))
	defer api.Close()

	pull, err := forge.New(api.URL, "wepwawet", "test-token").PullRequestByID(t.Context(), 0, 401)
	if err != nil || pull.ID != 401 || pull.BaseCommitHash != "" {
		t.Fatalf("pull request = %+v, err=%v", pull, err)
	}
}
