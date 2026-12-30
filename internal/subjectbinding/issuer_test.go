package subjectbinding_test

import (
	"context"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
)

type oneTimeIssuer struct{ *fakeIssuer }

func (f *oneTimeIssuer) Value(context.Context, int64) (string, error) {
	return "", subjectbinding.ErrValueUnavailable
}

// Catches: a crash around a one-time create response strands an active
// provider token or causes a second token after OpenBao already committed the
// first one's plaintext.
func TestIssuerRecoversOneTimeCredentialsThroughAuthority(t *testing.T) {
	provider := &oneTimeIssuer{fakeIssuer: &fakeIssuer{
		next:   1,
		values: map[int64]string{1: "lost"},
		names:  map[string]int64{"planned": 1},
	}}
	authority := &fakeBindingAuthority{}
	issuer := subjectbinding.NewIssuer(authority, providers(provider))

	tokenID, version, err := issuer.Ensure(context.Background(), contract.BindingOneDev, "agent",
		"planned", "wepwawet/subject-bindings/host/user/onedev", 0)
	if err != nil {
		t.Fatal(err)
	}
	if tokenID != 2 || version != 1 || len(provider.deleted) != 1 || provider.deleted[0] != 1 {
		t.Fatalf("issue = token %d generation %d deleted=%v", tokenID, version, provider.deleted)
	}

	before := provider.next
	recoveredID, recoveredVersion, err := issuer.Ensure(context.Background(), contract.BindingOneDev, "agent",
		"planned", "wepwawet/subject-bindings/host/user/onedev", 0)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredID != tokenID || recoveredVersion != version || provider.next != before {
		t.Fatalf("recovery = token %d generation %d issued=%d", recoveredID, recoveredVersion, provider.next)
	}
}
