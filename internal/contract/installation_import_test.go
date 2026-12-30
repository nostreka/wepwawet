package contract_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: an installation-only alias not counting as a binding, so a document
// whose imported credential is consumed by an installation and by nothing else
// is refused as unbound — the shape every consumer of this feature has, and the
// one the store tests cannot see because they start after validation.
func TestImportedInstallationAliasIsABinding(t *testing.T) {
	document := `x-wepwawet:
  version: 1
  deployment: consumer
  secrets:
    tetra-inbound:
      source:
        kind: import
        id: deployment/producer/jamie/bridge-token
  installations:
    workstation:
      application: seszat
      secrets:
        tetra: tetra-inbound
      target: hickory
      executor: jamie
services: {}
`
	validated, err := contract.Validate(context.Background(), []byte(document), "consumer")
	if err != nil {
		t.Fatalf("validation error = %v", err)
	}
	if len(validated.Result.Installations) != 1 ||
		validated.Result.Installations[0].Secrets["tetra"] != "tetra-inbound" {
		t.Fatalf("installation secrets = %+v", validated.Result.Installations)
	}

	retired := strings.Replace(document, `    tetra-inbound:
      source:`, `    tetra-inbound:
      state: retired
      source:`, 1)
	if _, err := contract.Validate(context.Background(), []byte(retired), "consumer"); err == nil ||
		!strings.Contains(err.Error(), "must have no remaining binding") {
		t.Fatalf("retired imported alias bound by an installation error = %v", err)
	}
}
