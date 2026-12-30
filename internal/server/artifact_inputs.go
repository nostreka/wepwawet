package server

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

// A report is bounded by its images, their public inputs and its whole body.
// The image limit exceeds what fitted into the body before inputs existed.
const (
	maxArtifactReportBytes = 128 << 10
	maxReportedArtifacts   = 128
	maxPublicInputs        = 32
)

// Public inputs come only from GitHub, so a private forge path can never be
// recorded as a public source.
var (
	publicRepositoryPattern = regexp.MustCompile(`^github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	publicVersionPattern    = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._+@/-]{0,127}$`)
	publicAssetPattern      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+@-]{0,254}$`)
)

// validatePublicInputs checks one image's declaration. Omitting the list is
// valid and declares nothing; an empty one is refused so that a publisher whose
// evidence went missing does not mistake it for a recorded declaration.
func validatePublicInputs(inputs []store.PublicInput) error {
	if inputs == nil {
		return nil
	}
	if len(inputs) == 0 {
		return errors.New("public_inputs must be omitted when there are none")
	}
	if len(inputs) > maxPublicInputs {
		return fmt.Errorf("public_inputs has more than %d entries", maxPublicInputs)
	}
	for index, input := range inputs {
		field := func(name, rule string) error {
			return fmt.Errorf("public_inputs[%d].%s must be %s", index, name, rule)
		}
		switch {
		case contract.ValidIdent(input.Component) != nil:
			return field("component", "a lowercase hyphen-separated name")
		case !publicRepositoryPattern.MatchString(input.Repository) || strings.HasSuffix(input.Repository, ".git"):
			return field("repository", "github.com/<owner>/<name>")
		case input.SourceCommit != "" && !commitPattern.MatchString(input.SourceCommit):
			return field("source_commit", "a full lowercase 40-character hexadecimal SHA, or omitted when unknown")
		case !publicVersionPattern.MatchString(input.Version):
			return field("version", "a release tag of at most 128 characters")
		case !publicAssetPattern.MatchString(input.Asset):
			return field("asset", "a release asset file name of at most 255 characters")
		case !digestPattern.MatchString(input.AssetDigest):
			return field("asset_digest", "a lowercase sha256:<64 hexadecimal characters> digest")
		}
		if slices.ContainsFunc(inputs[:index], func(earlier store.PublicInput) bool {
			return store.ComparePublicInputs(earlier, input) == 0
		}) {
			return fmt.Errorf("public_inputs[%d] repeats an earlier component, repository, version and asset", index)
		}
	}
	return nil
}
