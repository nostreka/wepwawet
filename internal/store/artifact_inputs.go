package store

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// PublicInput is one public release asset a publisher declares its image
// contains. Wepwawet records the declaration and does not verify it.
type PublicInput struct {
	Component  string `json:"component"`
	Repository string `json:"repository"`
	// SourceCommit is empty when the publisher could not prove which commit
	// produced the asset.
	SourceCommit string `json:"source_commit,omitempty"`
	Version      string `json:"version"`
	Asset        string `json:"asset"`
	AssetDigest  string `json:"asset_digest"`
}

// ComparePublicInputs orders inputs by the identity that may occur once per
// image. Two inputs comparing equal describe the same included asset.
func ComparePublicInputs(a, b PublicInput) int {
	return cmp.Or(
		cmp.Compare(a.Component, b.Component),
		cmp.Compare(a.Repository, b.Repository),
		cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.Asset, b.Asset),
	)
}

// ArtifactInputsConflictError refuses public inputs that contradict the ones
// already recorded for the same report.
type ArtifactInputsConflictError struct {
	SourceCommit string
	PackagePath  string
}

func (e *ArtifactInputsConflictError) Error() string {
	return fmt.Sprintf("artifact identity source_commit=%s package_path=%s already has different public_inputs",
		e.SourceCommit, e.PackagePath)
}

// mergePublicInputs combines a repeated declaration with the recorded one. An
// omitted list or commit declares nothing, so it neither erases nor contradicts
// a recorded fact; it reports false when the declarations disagree.
func mergePublicInputs(recorded, reported []PublicInput) ([]PublicInput, bool) {
	if len(reported) == 0 {
		return recorded, true
	}
	merged := slices.Clone(reported)
	slices.SortFunc(merged, ComparePublicInputs)
	if len(recorded) == 0 {
		return merged, true
	}
	if len(recorded) != len(merged) {
		return nil, false
	}
	for index, known := range recorded {
		if merged[index].SourceCommit == "" {
			merged[index].SourceCommit = known.SourceCommit
		}
		if known.SourceCommit == "" {
			known.SourceCommit = merged[index].SourceCommit
		}
		if merged[index] != known {
			return nil, false
		}
	}
	return merged, true
}

// recordPublicInputs merges reported into the row's recorded inputs and tells
// whether that added anything. It leaves updated_at alone, because promotion
// and provenance selection order reports by it.
func recordPublicInputs(tx *sql.Tx, artifact *Artifact, reported []PublicInput) (bool, error) {
	merged, compatible := mergePublicInputs(artifact.PublicInputs, reported)
	if !compatible {
		return false, &ArtifactInputsConflictError{
			SourceCommit: artifact.SourceCommit, PackagePath: artifact.PackagePath,
		}
	}
	if slices.Equal(merged, artifact.PublicInputs) {
		return false, nil
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE product_artifacts SET public_inputs = ? WHERE id = ?`,
		string(encoded), artifact.ID); err != nil {
		return false, err
	}
	artifact.PublicInputs = merged
	return true, nil
}
