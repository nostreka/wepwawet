package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// Candidate is the public description of one candidate physical recovery
// root. It travels beside the manifest and envelopes, and the control plane
// registers exactly it. Nothing in it is secret: the phrase is derived from
// the manifest digest and confirms which sheet the operator is holding.
type Candidate struct {
	Format            string `json:"format"`
	Generation        string `json:"generation"`
	RootOfTrustSHA256 string `json:"root_of_trust_sha256"`
	Recipient         string `json:"recipient"`
	Synthetic         bool   `json:"synthetic,omitempty"`
	ActivationPhrase  string `json:"activation_phrase"`
	BuiltAt           string `json:"built_at"`
}

// CandidateFormat versions the candidate description.
const CandidateFormat = "wepwawet-recovery-candidate/1"

var (
	generationRE = regexp.MustCompile(`^root-[0-9]{8}T[0-9]{6}Z$`)
	digestRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	phraseRE     = regexp.MustCompile(`^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$`)
)

// ValidGeneration reports whether a value is a root generation identity.
func ValidGeneration(generation string) bool { return generationRE.MatchString(generation) }

// ActivationPhrase derives the short non-secret phrase printed on the sheet
// from the root-of-trust manifest digest: four groups of four hex digits.
// Entering it confirms the sheet bound to exactly this manifest exists.
func ActivationPhrase(rootOfTrustSHA256 string) string {
	d := rootOfTrustSHA256
	return d[0:4] + "-" + d[4:8] + "-" + d[8:12] + "-" + d[12:16]
}

// Validate checks a candidate description's shape and that its phrase is the
// one its digest derives.
func (c Candidate) Validate() error {
	if c.Format != CandidateFormat {
		return errors.New("unknown candidate format")
	}
	if !ValidGeneration(c.Generation) {
		return errors.New("the candidate generation is not a root generation identity")
	}
	if !digestRE.MatchString(c.RootOfTrustSHA256) {
		return errors.New("the candidate names no root-of-trust manifest digest")
	}
	if !strings.HasPrefix(c.Recipient, "age1") {
		return errors.New("the candidate names no age recipient")
	}
	if !phraseRE.MatchString(c.ActivationPhrase) || c.ActivationPhrase != ActivationPhrase(c.RootOfTrustSHA256) {
		return errors.New("the activation phrase is not derived from the manifest digest")
	}
	if _, err := time.Parse(time.RFC3339, c.BuiltAt); err != nil {
		return errors.New("the candidate build time is unusable")
	}
	return nil
}

// BuildCandidate assembles the complete sealed set from the envelopes sealed
// in this session, filling every item this session did not seal from the
// imported base set unchanged, and writes the candidate: the root-of-trust
// manifest, the five envelopes and the candidate description.
func (w *Workspace) BuildCandidate(now time.Time) (Candidate, error) {
	identity, err := w.LoadIdentity()
	if err != nil {
		return Candidate{}, err
	}
	if _, err := os.Lstat(w.path(dirCandidate)); err == nil {
		return Candidate{}, errors.New("a candidate already exists; export it or run `candidate discard` first")
	}
	base, baseErr := w.readBaseSet()
	manifest := target.RootOfTrustManifest{Format: target.RootOfTrustFormat, Recipient: identity.Recipient()}
	sources := map[string]string{}
	metadata := map[string]map[string]string{}
	var missing []string
	for _, typ := range MaterialTypes {
		sealedPath := w.path(dirEnvelopes, typ.Envelope)
		if _, err := os.Lstat(sealedPath + ".json"); err == nil {
			var item target.RootOfTrustItem
			body, err := os.ReadFile(sealedPath + ".json")
			if err != nil {
				return Candidate{}, err
			}
			if err := json.Unmarshal(body, &item); err != nil || item.Name != typ.Envelope || item.Type != typ.Type {
				return Candidate{}, fmt.Errorf("the sealed record of %s is unusable", typ.Name)
			}
			if err := verifyEnvelope(sealedPath, item); err != nil {
				return Candidate{}, err
			}
			manifest.Items = append(manifest.Items, item)
			sources[typ.Envelope] = sealedPath
			metadata[typ.Type] = item.Metadata
			continue
		}
		if baseErr == nil {
			if item, ok := base.item(typ.Envelope); ok {
				if base.manifest.Recipient != manifest.Recipient {
					return Candidate{}, errors.New("the imported sealed set is encrypted to another recipient; a changed identity needs every envelope re-sealed")
				}
				manifest.Items = append(manifest.Items, item)
				sources[typ.Envelope] = w.path(dirSealedSet, typ.Envelope)
				metadata[typ.Type] = item.Metadata
				continue
			}
		}
		missing = append(missing, typ.Name)
	}
	if len(missing) > 0 {
		hint := "seal them"
		if baseErr != nil {
			hint += " or import the current sealed set (" + baseErr.Error() + ")"
		}
		return Candidate{}, fmt.Errorf("the candidate is incomplete: %s not sealed in this session; %s", strings.Join(missing, ", "), hint)
	}
	if err := checkCandidateConsistency(metadata); err != nil {
		return Candidate{}, err
	}
	for _, item := range manifest.Items {
		if item.Metadata["synthetic"] == "true" {
			manifest.Synthetic = true
		}
	}
	staging := w.path(dirCandidate + ".tmp")
	_ = removeAll(staging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return Candidate{}, err
	}
	for _, item := range manifest.Items {
		body, err := os.ReadFile(sources[item.Name])
		if err != nil {
			return Candidate{}, err
		}
		if err := os.WriteFile(filepath.Join(staging, item.Name), body, 0o600); err != nil {
			return Candidate{}, err
		}
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Candidate{}, err
	}
	manifestBody = append(manifestBody, '\n')
	if err := os.WriteFile(filepath.Join(staging, fileManifest), manifestBody, 0o600); err != nil {
		return Candidate{}, err
	}
	sum := sha256.Sum256(manifestBody)
	digest := hex.EncodeToString(sum[:])
	candidate := Candidate{
		Format: CandidateFormat, Generation: "root-" + now.UTC().Format("20060102T150405Z"),
		RootOfTrustSHA256: digest, Recipient: manifest.Recipient, Synthetic: manifest.Synthetic,
		ActivationPhrase: ActivationPhrase(digest), BuiltAt: now.UTC().Format(time.RFC3339),
	}
	body, _ := json.MarshalIndent(candidate, "", "  ")
	if err := os.WriteFile(filepath.Join(staging, fileCandidate), append(body, '\n'), 0o600); err != nil {
		return Candidate{}, err
	}
	if err := os.Rename(staging, w.path(dirCandidate)); err != nil {
		return Candidate{}, err
	}
	return candidate, nil
}

// LoadCandidate returns the candidate of this session.
func (w *Workspace) LoadCandidate() (Candidate, error) {
	body, err := os.ReadFile(w.path(dirCandidate, fileCandidate))
	if err != nil {
		if os.IsNotExist(err) {
			return Candidate{}, errors.New("no candidate has been built in this session")
		}
		return Candidate{}, err
	}
	var candidate Candidate
	if err := json.Unmarshal(body, &candidate); err != nil {
		return Candidate{}, errors.New("the candidate description is unusable")
	}
	if err := candidate.Validate(); err != nil {
		return Candidate{}, err
	}
	return candidate, nil
}

// DiscardCandidate destroys the built candidate. Sealed envelopes stay so the
// candidate can be rebuilt after another material is sealed.
func (w *Workspace) DiscardCandidate() error {
	return removeAll(w.path(dirCandidate))
}

func verifyEnvelope(path string, item target.RootOfTrustItem) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if int64(len(body)) != item.SizeBytes || hex.EncodeToString(sum[:]) != item.SHA256 {
		return fmt.Errorf("%s does not match its recorded size and digest", item.Name)
	}
	if !strings.HasPrefix(string(body), ageHeader) {
		return fmt.Errorf("%s is not an age envelope", item.Name)
	}
	return nil
}

// baseSet is an imported sealed set: the current envelopes, opaque, and the
// digest of its manifest - the root of trust the current sheet authorizes.
type baseSet struct {
	manifest target.RootOfTrustManifest
	digest   string
}

func (b baseSet) item(name string) (target.RootOfTrustItem, bool) {
	for _, item := range b.manifest.Items {
		if item.Name == name {
			return item, true
		}
	}
	return target.RootOfTrustItem{}, false
}

func (w *Workspace) readBaseSet() (baseSet, error) {
	dir := w.path(dirSealedSet)
	manifest, err := target.ReadRootOfTrustSet(dir)
	if err != nil {
		return baseSet{}, fmt.Errorf("no usable imported sealed set: %w", err)
	}
	body, err := os.ReadFile(filepath.Join(dir, fileManifest))
	if err != nil {
		return baseSet{}, err
	}
	sum := sha256.Sum256(body)
	return baseSet{manifest: manifest, digest: hex.EncodeToString(sum[:])}, nil
}
