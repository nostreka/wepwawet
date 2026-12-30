package contract_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: an incomplete freeze declaration is accepted as a protective hold,
// or a valid hold is lost between document validation and revision acceptance.
func TestUnitFreezeDeclaration(t *testing.T) {
	raw, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, freeze string
		valid        bool
	}{
		{"valid", "{revision: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', reason: 'Keep stable until migration is tested'}", true},
		{"short revision", "{revision: abc, reason: 'Keep stable'}", false},
		{"missing reason", "{revision: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}", false},
		{"empty", "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(string(raw), "      target: alder", "      target: alder\n      freeze: "+tc.freeze, 1)
			validated, err := contract.Validate(context.Background(), []byte(doc), "wepwawet-proof")
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && err == nil {
				t.Fatal("invalid freeze accepted")
			}
			if tc.valid {
				// Check the value-free representation consumed by the store too.
				if len(validated.Result.Units) != 1 {
					t.Fatal("unit missing")
				}
				freeze := validated.Result.Units[0].Freeze
				if freeze == nil || freeze.Revision != strings.Repeat("a", 40) || freeze.Reason != "Keep stable until migration is tested" {
					t.Fatalf("freeze lost: %+v", freeze)
				}
			}
		})
	}
}
