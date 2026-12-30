package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/revision"
)

// Catches: the operator plan hiding exact-SHA provenance or rendering a
// different resource/action than the impact object returned to JSON callers.
func TestWriteImpact(t *testing.T) {
	impact := revision.ImpactView{
		Deployment: "memory", Repository: "nostreka/memory/deployment",
		Revision: strings.Repeat("2", 40), DocumentSHA: strings.Repeat("a", 64),
		CurrentDesiredSHA: strings.Repeat("1", 40),
		CurrentLive:       map[string]string{"alder": strings.Repeat("1", 40)},
		FrozenUnits:       map[string]contract.Freeze{"alder": {Revision: strings.Repeat("1", 40), Reason: "Await migration tests"}},
		Compose:           map[string]bundle.ComposeScope{"aspen": {Recreate: []string{"web"}, Restart: []string{"jobs"}}},
		Changes: []revision.ImpactChange{{
			Identity: "unit/alder", Kind: "unit", Action: "update",
			Planned: map[string]any{"target": "alder"},
		}},
	}
	var out bytes.Buffer
	if err := writeImpact(&out, impact); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"deployment=memory", "revision=" + impact.Revision,
		"document_sha256=" + impact.DocumentSHA, "live unit=alder sha=",
		"frozen unit=alder revision=" + strings.Repeat("1", 40) + ` reason="Await migration tests"`,
		"compose unit=aspen recreate=[web] restart=[jobs] create=[] remove=[] run=[]\n",
		"change action=update resource=unit/alder kind=unit", `planned={"target":"alder"}`,
	} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("plan omitted %q: %s", expected, out.String())
		}
	}
}
