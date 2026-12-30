package target

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReadRootOfTrustSet proves a directory is exactly a root-of-trust manifest
// plus the five envelopes it names, at their recorded sizes and digests, and
// returns the manifest. It never opens an envelope.
func ReadRootOfTrustSet(dir string) (RootOfTrustManifest, error) {
	return ReadRootOfTrustSetWith(dir, nil)
}

// ReadRootOfTrustSetWith is ReadRootOfTrustSet allowing the named extra
// files beside the set, such as the candidate description.
func ReadRootOfTrustSetWith(dir string, extra []string) (RootOfTrustManifest, error) {
	manifest, _, _, err := readRootOfTrust(dir)
	if err != nil {
		return manifest, err
	}
	named := map[string]bool{}
	for _, item := range manifest.Items {
		if err := checkSeedFile(dir, SeedFile{Path: item.Name, SizeBytes: item.SizeBytes, SHA256: item.SHA256}); err != nil {
			return manifest, err
		}
		named[item.Name] = true
	}
	for _, name := range extra {
		named[name] = true
	}
	return manifest, checkExactTree(dir, named)
}

// InstallRootOfTrust replaces the sealed root-of-trust input with the set
// exported from a workbench candidate, atomically: the candidate is verified
// in a staging directory beside the input, the input that was live is kept
// as `<dir>.superseded`, and the swap is the last step. It refuses to put a
// synthetic set where a real one is, so an exercise can never displace the
// real sealed set. It runs as root on the seed target.
func InstallRootOfTrust(dir, candidateDir string) (RootOfTrustManifest, error) {
	candidate, err := ReadRootOfTrustSetWith(candidateDir, []string{"candidate.json"})
	if err != nil {
		return candidate, fmt.Errorf("the candidate is not a complete sealed set: %w", err)
	}
	if current, err := ReadRootOfTrustSet(dir); err == nil {
		if candidate.Synthetic && !current.Synthetic {
			return candidate, errors.New("refusing to replace the real sealed set with a synthetic one")
		}
	} else if !os.IsNotExist(err) {
		if _, statErr := os.Lstat(dir); statErr == nil {
			return candidate, fmt.Errorf("the current sealed input is not a usable set; repair it before installing: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return candidate, err
	}
	staging := dir + ".new"
	_ = os.RemoveAll(staging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return candidate, err
	}
	for _, name := range append([]string{seedManifestName}, itemNames(candidate)...) {
		body, err := os.ReadFile(filepath.Join(candidateDir, name))
		if err != nil {
			return candidate, err
		}
		if err := os.WriteFile(filepath.Join(staging, name), body, 0o600); err != nil {
			return candidate, err
		}
	}
	if _, err := ReadRootOfTrustSet(staging); err != nil {
		return candidate, fmt.Errorf("the staged set did not verify: %w", err)
	}
	superseded := dir + ".superseded"
	_ = os.RemoveAll(superseded)
	if _, err := os.Lstat(dir); err == nil {
		if err := os.Rename(dir, superseded); err != nil {
			return candidate, err
		}
	}
	if err := os.Rename(staging, dir); err != nil {
		return candidate, err
	}
	return candidate, nil
}

func itemNames(manifest RootOfTrustManifest) []string {
	names := make([]string, 0, len(manifest.Items))
	for _, item := range manifest.Items {
		names = append(names, item.Name)
	}
	return names
}
