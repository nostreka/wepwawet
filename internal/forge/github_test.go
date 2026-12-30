package forge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

// gitHubAnswers serves fixed answers by "METHOD path" and records the bodies
// of the requests it got. Everything else is a 404.
type gitHubAnswers struct {
	answers map[string]string
	status  map[string]int
	bodies  map[string]string
}

func newGitHubAnswers(t *testing.T, answers map[string]string) (*GitHub, *gitHubAnswers) {
	t.Helper()
	fake := &gitHubAnswers{answers: answers, status: map[string]int{}, bodies: map[string]string{}}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.EscapedPath()
		body, _ := io.ReadAll(r.Body)
		fake.bodies[key] = string(body)
		answer, found := fake.answers[key]
		if !found {
			http.NotFound(w, r)
			return
		}
		if status := fake.status[key]; status != 0 {
			w.WriteHeader(status)
		}
		io.WriteString(w, answer)
	}))
	t.Cleanup(api.Close)
	client := NewGitHub("token")
	client.APIURL, client.RegistryURL = api.URL, api.URL
	return client, fake
}

func TestGitHubAutoMergeWaitsForTheRequiredPreflight(t *testing.T) {
	const (
		pull  = "GET /repositories/7/pulls/3"
		rules = "GET /repositories/7/rules/branches/main"
		merge = "PUT /repositories/7/pulls/3/merge"
	)
	open := `{"number":3,"node_id":"PR_3","state":"open","auto_merge":null,"head":{"ref":"p","sha":"abc"},"base":{"ref":"main"}}`
	required := `[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"preflight-revision","integration_id":15368}]}}]`

	client, fake := newGitHubAnswers(t, map[string]string{pull: open, rules: `[]`, "POST /graphql": `{}`, merge: `{}`})
	if merged, err := client.SetAutoMerge(context.Background(), 7, 3, true); merged || err == nil {
		t.Fatalf("a repository without the check: merged=%v err=%v", merged, err)
	}
	if fake.bodies["POST /graphql"] != "" || fake.bodies[merge] != "" {
		t.Fatal("a repository without the check was asked to merge")
	}

	for _, other := range []string{`{"context":"preflight-revision"}`, `{"context":"preflight-revision","integration_id":1}`} {
		fake.answers[rules] = `[{"type":"required_status_checks","parameters":{"required_status_checks":[` + other + `]}}]`
		if merged, err := client.SetAutoMerge(context.Background(), 7, 3, true); merged || err == nil || fake.bodies["POST /graphql"] != "" {
			t.Fatalf("a check anybody can report %s: merged=%v err=%v", other, merged, err)
		}
	}

	fake.answers[rules] = required
	if merged, err := client.SetAutoMerge(context.Background(), 7, 3, true); merged || err != nil {
		t.Fatalf("waiting for the check: merged=%v err=%v", merged, err)
	}
	if fake.bodies[merge] != "" {
		t.Fatal("merged although GitHub accepted auto-merge")
	}

	fake.answers["POST /graphql"] = `{"errors":[{"message":"Pull request Pull request is in clean status"}]}`
	if merged, err := client.SetAutoMerge(context.Background(), 7, 3, true); !merged || err != nil {
		t.Fatalf("nothing left to wait for: merged=%v err=%v", merged, err)
	}
	if !strings.Contains(fake.bodies[merge], `"sha":"abc"`) {
		t.Fatalf("the merge names no checked head: %s", fake.bodies[merge])
	}
}

func TestGitHubLeavesOtherPeoplesPromotionCommitsAlone(t *testing.T) {
	commit := func(author, file string) string {
		return `{"sha":"` + testCommit + `","commit":{"message":"Promote web image"},"author":{"id":` + author +
			`},"parents":[{"sha":"p"}],"files":[{"filename":"` + file + `"}]}`
	}
	for name, test := range map[string]struct {
		commit string
		pull   PullRequest
		ok     bool
	}{
		"ours":               {commit("5", "deployment.yaml"), PullRequest{ID: 3, SubmitterID: 5}, true},
		"another author":     {commit("6", "deployment.yaml"), PullRequest{ID: 3, SubmitterID: 5}, false},
		"another file":       {commit("5", ".github/workflows/deployment.yml"), PullRequest{ID: 3, SubmitterID: 5}, false},
		"another submitter":  {commit("5", "deployment.yaml"), PullRequest{ID: 3, SubmitterID: 6}, false},
		"a draft of our own": {commit("5", "deployment.yaml"), PullRequest{ID: 3, SubmitterID: 5, WorkInProgress: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := newGitHubAnswers(t, map[string]string{
				"GET /user":                                 `{"id":5}`,
				"GET /repositories/7/compare/a...b":         `{"total_commits":1,"commits":[` + test.commit + `]}`,
				"GET /repositories/7/commits/" + testCommit: test.commit,
			})
			err := client.CheckPromotionBranch(context.Background(), 7, "a", "b", "Promote web image", test.pull)
			if (err == nil) != test.ok {
				t.Fatalf("CheckPromotionBranch: %v", err)
			}
		})
	}
}

func TestGitHubDeploymentWithoutRulesetsStaysManual(t *testing.T) {
	created := `{"id":9,"full_name":"example/shop-deployment","default_branch":"main"}`
	client, fake := newGitHubAnswers(t, map[string]string{
		"GET /repositories/7":                                `{"id":7,"full_name":"example/shop","owner":{"login":"example","type":"User"}}`,
		"POST /user/repos":                                   created,
		"PUT /repositories/9/contents/deployment.yaml":       `{}`,
		"PUT /repositories/9/contents/" + GitHubWorkflowPath: `{}`,
		"POST /repositories/9/rulesets":                      `{"message":"Upgrade to GitHub Pro"}`,
	})
	fake.status["POST /repositories/9/rulesets"] = http.StatusForbidden
	id, notice, err := client.CreateDeployment(context.Background(), 7, "example/shop-deployment", "main", "d", "m", nil, nil)
	if id != 9 || notice == "" || err != nil {
		t.Fatalf("CreateDeployment = %d, %q, %v", id, notice, err)
	}
	if !strings.Contains(fake.bodies["POST /user/repos"], `"private":true`) {
		t.Fatal("the deployment repository is not private")
	}
}

func TestGitHubFormerNameIsAbsent(t *testing.T) {
	client, _ := newGitHubAnswers(t, map[string]string{
		"GET /repos/example/shop": `{"id":7,"full_name":"Example/Shop"}`,
		"GET /repos/example/old":  `{"id":7,"full_name":"example/shop"}`,
	})
	if id, err := client.ProjectID(context.Background(), "example/shop"); id != 7 || err != nil {
		t.Fatalf("ProjectID = %d, %v", id, err)
	}
	if _, err := client.ProjectID(context.Background(), "example/old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a former name: %v", err)
	}
}
