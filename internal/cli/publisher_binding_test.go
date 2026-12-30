package cli_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/forge"
)

// Catches: a fresh code-only product reporting a ready publisher while package
// management is disabled, or enabling it losing unrelated state on repeat bind
// or extending a deployment child's publishing authority.
func TestProductBindingEnablesPackagesOnlyOnTheProduct(t *testing.T) {
	fake := newFakeForge()
	fake.projectDocuments[parentProjectID] = map[string]json.RawMessage{
		"name":                json.RawMessage(`"site"`),
		"parentId":            json.RawMessage(`2`),
		"description":         json.RawMessage(`"Keep this description"`),
		"codeManagement":      json.RawMessage(`true`),
		"packManagement":      json.RawMessage(`false`),
		"issueManagement":     json.RawMessage(`false`),
		"timeTracking":        json.RawMessage(`true`),
		"gitPackConfig":       json.RawMessage(`{"window":37}`),
		"codeIndexingSetting": json.RawMessage(`{"futureOption":9007199254740993}`),
	}
	want := map[string]json.RawMessage{}
	for key, value := range fake.projectDocuments[parentProjectID] {
		want[key] = value
	}
	want["packManagement"] = json.RawMessage(`true`)
	fake.projectDocuments[childProjectID] = map[string]json.RawMessage{
		"packManagement": json.RawMessage(`false`),
	}
	fake.jobSecrets["unrelated"] = jobSecret{"keep", `on branch "develop"`}
	fake.userAuthorizations[parentProjectID] = append(fake.userAuthorizations[parentProjectID],
		userAuthorization{UserID: 45, RoleID: projectOwnerRole})
	grants := slices.Clone(fake.userAuthorizations[parentProjectID])
	unrelated := tokenAuthorization{TokenID: 42, ProjectID: 56, RoleID: readerRoleID}
	fake.ownedTokens[42] = "unrelated"
	fake.authorizations = append(fake.authorizations, unrelated)
	setupDeploymentCreate(t, fake)
	// Exercise the fresh binding path rather than the pre-bound product used
	// by the deployment-create fixture.
	t.Setenv("WEPWAWET_DATABASE", filepath.Join(t.TempDir(), "fresh.db"))

	var stdout, stderr bytes.Buffer
	args := []string{"repository", "bind", "--project", "jamie/site"}
	if code := cli.Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("fresh product bind exited %d: %s", code, stderr.String())
	}
	if !reflect.DeepEqual(fake.projectDocuments[parentProjectID], want) {
		t.Fatalf("binding changed unrelated project fields: %v", fake.projectDocuments[parentProjectID])
	}
	created := fake.createdTokens
	stdout.Reset()
	if code := cli.Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("repeated product bind exited %d: %s", code, stderr.String())
	}
	if fake.createdTokens != created || !reflect.DeepEqual(fake.projectDocuments[parentProjectID], want) {
		t.Fatal("repeated binding changed project state or issued another identity")
	}
	if !reflect.DeepEqual(fake.userAuthorizations[parentProjectID], grants) ||
		!slices.Contains(fake.authorizations, unrelated) {
		t.Fatal("binding changed unrelated grants")
	}
	if secret, _ := fake.secret("unrelated"); secret != (jobSecret{"keep", `on branch "develop"`}) {
		t.Fatal("binding changed an unrelated job secret")
	}
	projectWrites := 0
	for _, call := range fake.calls() {
		if call.method == http.MethodPost && call.path == "/~api/projects/12" {
			projectWrites++
		}
	}
	if projectWrites != 1 {
		t.Fatalf("fresh and repeated binds wrote the project %d times, want once", projectWrites)
	}

	fake.childExists = true
	stdout.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site/deployment"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("deployment-child bind exited %d: %s", code, stderr.String())
	}
	if fake.createdTokens != created || string(fake.projectDocuments[childProjectID]["packManagement"]) != "false" {
		t.Fatal("binding gave the deployment child publishing authority")
	}
	for _, call := range fake.calls() {
		if call.path == "/~api/projects/77" {
			t.Fatal("deployment-child binding inspected or changed package management")
		}
	}
}

// Catches: binding claiming publisher readiness when OneDev refuses to enable
// package management or cannot report the required boolean prerequisite.
func TestProductBindingReportsThePackageManagementPrerequisite(t *testing.T) {
	for _, failure := range []string{"write denied", "missing setting", "null setting"} {
		t.Run(failure, func(t *testing.T) {
			fake := newFakeForge()
			fake.projectDocuments[parentProjectID] = map[string]json.RawMessage{
				"packManagement": json.RawMessage(`false`),
			}
			switch failure {
			case "write denied":
				fake.refuseProjectWrites = true
			case "missing setting":
				delete(fake.projectDocuments[parentProjectID], "packManagement")
			case "null setting":
				fake.projectDocuments[parentProjectID]["packManagement"] = json.RawMessage(`null`)
			}
			env := setupDeploymentCreate(t, fake)
			var stdout, stderr bytes.Buffer
			if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
				&stdout, &stderr); code == 0 {
				t.Fatalf("binding reported success without package management: %s", stdout.String())
			}
			for _, text := range []string{"jamie/site", "packManagement=true", "enable Packages", "retry binding"} {
				if !strings.Contains(stderr.String(), text) {
					t.Fatalf("failure does not name the prerequisite or repair: %s", stderr.String())
				}
			}
			if stdout.Len() != 0 || fake.createdTokens != 0 || len(fake.authorizations) != 0 {
				t.Fatal("failed prerequisite still reported readiness or issued a publisher")
			}
			if _, present := fake.secret(forge.PublisherSecretName); present {
				t.Fatal("failed prerequisite still materialized a publisher")
			}
			assertNoPublisherState(t, env)
		})
	}
}
