package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

type fields = map[string]any

const (
	proofAPI = "git.example.com/nostreka/proof/api"
	proofWeb = "git.example.com/nostreka/proof/web"
)

// publicInputsFixture serves a product whose deployment promotes api and web
// as one release group.
func publicInputsFixture(t *testing.T) (*store.Store, *fakeForge, func(fields) *httptest.ResponseRecorder) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	productToken, _ := token.New()
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, _ := token.New()
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)
	head := strings.Repeat("a", 40)
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest2): true,
		},
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml": releaseGroupDeployment(
				"automatic", true, strings.Repeat("0", 64), strings.Repeat("0", 64)),
		},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	return database, forgeAPI, func(body fields) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts", bytes.NewReader(encoded))
		request.Header.Set("Authorization", "Bearer "+productToken.Value)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
}

func publicInput(component string) fields {
	return fields{
		"component": component, "repository": "github.com/nostreka/" + component,
		"source_commit": strings.Repeat("b", 40), "version": "v1.2.84",
		"asset": component + "-linux-x64.tar.gz", "asset_digest": artifactDigest3,
	}
}

type inputsResponse struct {
	Idempotent   bool     `json:"idempotent"`
	PublicInputs []fields `json:"public_inputs"`
	Artifacts    []struct {
		PackagePath  string   `json:"package_path"`
		Promotion    string   `json:"promotion"`
		Idempotent   bool     `json:"idempotent"`
		PublicInputs []fields `json:"public_inputs"`
	} `json:"artifacts"`
}

func acceptedInputs(t *testing.T, response *httptest.ResponseRecorder) inputsResponse {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("report returned %d: %s", response.Code, response.Body.String())
	}
	var accepted inputsResponse
	decode(t, response.Body.Bytes(), &accepted)
	return accepted
}

// Catches: a publisher unable to prove its declaration was stored, a retry by a
// publisher without inputs erasing them, and a report of the same bytes from
// another commit inheriting or rewriting them.
func TestReportArtifactReturnsRecordedPublicInputs(t *testing.T) {
	_, _, report := publicInputsFixture(t)
	single := func(commit string, inputs ...fields) fields {
		body := fields{"source_commit": strings.Repeat(commit, 40), "package_path": proofAPI, "digest": artifactDigest1}
		if len(inputs) > 0 {
			body["public_inputs"] = inputs
		}
		return body
	}

	legacy := report(single("3"))
	if accepted := acceptedInputs(t, legacy); accepted.Idempotent ||
		strings.Contains(legacy.Body.String(), "public_inputs") {
		t.Fatalf("report without inputs = %s", legacy.Body.String())
	}
	unproven := publicInput("ntsk")
	delete(unproven, "source_commit")
	want := []fields{unproven, publicInput("seszat")}
	for _, step := range []struct {
		name       string
		body       fields
		idempotent bool
	}{
		{"first declaration", single("3", publicInput("seszat"), unproven), false},
		{"exact retry", single("3", publicInput("seszat"), unproven), true},
		{"retry without inputs", single("3"), true},
	} {
		accepted := acceptedInputs(t, report(step.body))
		if accepted.Idempotent != step.idempotent || !reflect.DeepEqual(accepted.PublicInputs, want) ||
			len(accepted.Artifacts) != 1 || !reflect.DeepEqual(accepted.Artifacts[0].PublicInputs, want) {
			t.Fatalf("%s = %+v", step.name, accepted)
		}
	}

	if other := acceptedInputs(t, report(single("4"))); other.PublicInputs != nil {
		t.Fatalf("same bytes from another commit inherited inputs: %+v", other)
	}
	moved := publicInput("seszat")
	moved["source_commit"] = strings.Repeat("c", 40)
	if other := acceptedInputs(t, report(single("4", moved))); !reflect.DeepEqual(other.PublicInputs, []fields{moved}) {
		t.Fatalf("moved tag in another report = %+v", other)
	}
	if first := acceptedInputs(t, report(single("3"))); !reflect.DeepEqual(first.PublicInputs, want) {
		t.Fatalf("another report rewrote the first one: %+v", first)
	}
}

// Catches: a group losing which member contains what, inputs changing whether a
// group is complete, and a contradicted member letting the rest of the report
// be recorded or promoted.
func TestReportReleaseGroupPublicInputs(t *testing.T) {
	database, forgeAPI, report := publicInputsFixture(t)
	commit := strings.Repeat("3", 40)
	group := func(webInput fields) fields {
		return fields{"source_commit": commit, "artifacts": []fields{
			{"package_path": proofAPI, "digest": artifactDigest1, "public_inputs": []fields{publicInput("connect")}},
			{"package_path": proofWeb, "digest": artifactDigest2, "public_inputs": []fields{webInput}},
		}}
	}

	partial := acceptedInputs(t, report(fields{"source_commit": commit, "artifacts": []fields{
		{"package_path": proofWeb, "digest": artifactDigest2, "public_inputs": []fields{publicInput("seszat")}},
	}}))
	if partial.Artifacts[0].Promotion != store.PromotionIncomplete ||
		!reflect.DeepEqual(partial.Artifacts[0].PublicInputs, []fields{publicInput("seszat")}) {
		t.Fatalf("incomplete group = %+v", partial)
	}
	before, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}

	changed := publicInput("seszat")
	changed["asset_digest"] = artifactDigest1
	refused := report(group(changed))
	if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), proofWeb) {
		t.Fatalf("contradicting group returned %d: %s", refused.Code, refused.Body.String())
	}
	after, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || forgeAPI.createdBranches != 0 || len(forgeAPI.pulls) != 0 {
		t.Fatalf("contradicting group had effects: before=%+v after=%+v branches=%d pulls=%d",
			before, after, forgeAPI.createdBranches, len(forgeAPI.pulls))
	}

	for _, retry := range []bool{false, true} {
		accepted := acceptedInputs(t, report(group(publicInput("seszat"))))
		if accepted.Idempotent != retry || accepted.PublicInputs != nil || len(accepted.Artifacts) != 2 ||
			accepted.Artifacts[0].PackagePath != proofAPI || accepted.Artifacts[0].Idempotent != retry ||
			!reflect.DeepEqual(accepted.Artifacts[0].PublicInputs, []fields{publicInput("connect")}) ||
			accepted.Artifacts[1].PackagePath != proofWeb || !accepted.Artifacts[1].Idempotent ||
			!reflect.DeepEqual(accepted.Artifacts[1].PublicInputs, []fields{publicInput("seszat")}) ||
			accepted.Artifacts[0].Promotion != store.PromotionAutoMerge {
			t.Fatalf("complete group retry=%t = %+v", retry, accepted)
		}
	}
	if len(forgeAPI.pulls) != 1 {
		t.Fatalf("group opened %d pull requests", len(forgeAPI.pulls))
	}
}

// Catches: unbounded, ambiguous or private source data entering the ledger, and
// a report of the largest documented size being refused by the body limit.
func TestReportArtifactValidatesPublicInputs(t *testing.T) {
	database, _, report := publicInputsFixture(t)
	withInputs := func(inputs any) fields {
		return fields{"source_commit": strings.Repeat("3", 40), "package_path": proofAPI,
			"digest": artifactDigest1, "public_inputs": inputs}
	}
	many := func(count int) []fields {
		inputs := make([]fields, count)
		for index := range inputs {
			inputs[index] = publicInput("seszat")
			inputs[index]["asset"] = fmt.Sprintf("%0255d", index)
			inputs[index]["version"] = strings.Repeat("v", 128)
		}
		return inputs
	}
	invalid := map[string]fields{
		"empty list":      withInputs([]fields{}),
		"too many inputs": withInputs(many(33)),
		"repeated input":  withInputs([]fields{publicInput("seszat"), publicInput("seszat")}),
		"inputs beside an artifacts list": {"source_commit": strings.Repeat("3", 40),
			"public_inputs": []fields{publicInput("seszat")},
			"artifacts":     []fields{{"package_path": proofAPI, "digest": artifactDigest1}}},
		"too many artifacts": {"source_commit": strings.Repeat("3", 40), "artifacts": make([]fields, 129)},
	}
	for field, values := range map[string][]string{
		"component":     {"", "Seszat", "a/b"},
		"repository":    {"", "nostreka/seszat", "git.example.com/nostreka/ai", "https://github.com/nostreka/seszat", "github.com/nostreka/..", "github.com/nostreka/seszat.git", "github.com/nostreka/seszat/x"},
		"source_commit": {"b1b2b3b", "main", strings.Repeat("B", 40)},
		"version":       {"", "v1 2", strings.Repeat("v", 129)},
		"asset":         {"", "../seszat.tar.gz", "dir/seszat.tar.gz", "seszat.tar.gz\n", strings.Repeat("a", 256)},
		"asset_digest":  {"", strings.Repeat("3", 64), "sha256:3333"},
	} {
		for _, value := range values {
			input := publicInput("seszat")
			input[field] = value
			invalid[fmt.Sprintf("%s=%q", field, value)] = withInputs([]fields{input})
		}
	}
	for name, body := range invalid {
		if response := report(body); response.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d: %s", name, response.Code, response.Body.String())
		}
	}
	if artifacts, err := database.Artifacts(""); err != nil || len(artifacts) != 0 {
		t.Fatalf("invalid reports entered the ledger: %+v %v", artifacts, err)
	}

	if accepted := acceptedInputs(t, report(withInputs(many(32)))); len(accepted.PublicInputs) != 32 {
		t.Fatalf("largest list kept %d inputs", len(accepted.PublicInputs))
	}
}
