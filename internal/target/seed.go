package target

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// DefaultSeedRoot is the root-owned seed tree: retained generations, the
// content-addressed artifact store they share, and the selection links.
const DefaultSeedRoot = DefaultBrokerHome + "/seed"

// DefaultSeedInputRoot holds the inputs the substrate authority delivers for
// assembly. Each input directory carries its own manifest; the assembler
// copies only what that manifest names and only when the bytes match it.
const DefaultSeedInputRoot = DefaultBrokerHome + "/seed-inputs"

// On-disk contracts. A read-back reads the format string first and refuses
// one it does not know.
const (
	SeedManifestFormat = "wepwawet-recovery-seed/2"
	SeedInputFormat    = "wepwawet-seed-input/1"
	RootOfTrustFormat  = "wepwawet-root-of-trust/1"
)

// The seed layout. Input directory names match their place in a generation.
const (
	seedManifestName     = "manifest.json"
	seedGenerationsDir   = "generations"
	seedStoreDir         = "store/sha256"
	seedSelectedLink     = "selected"
	seedPreviousLink     = "previous"
	seedReadbackDir      = "readback"
	seedStateDir         = "state"
	SeedInputArtifacts   = "artifacts"
	SeedInputBootstrap   = "bootstrap"
	SeedInputSealed      = "sealed/root-of-trust"
	seedReferenceFile    = "references/foundation-points.json"
	seedGenerationLayout = "20060102T150405Z"
)

// seedGenerationRE is the generation identity grammar: the UTC assembly
// second. It sorts chronologically and is safe as a directory name and a tag.
var seedGenerationRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)

// ValidSeedGeneration reports whether a value is a generation identity.
func ValidSeedGeneration(generation string) bool {
	return seedGenerationRE.MatchString(generation)
}

// RootOfTrustItems is the complete sealed set, in manifest order. The seed
// carries these five envelopes opaquely: it verifies their sizes and digests
// against the root-of-trust manifest and never opens one.
var RootOfTrustItems = []RootOfTrustItem{
	{Name: "root-ca-private.age", Type: "root-ca"},
	{Name: "openbao-root-token.age", Type: "openbao-root-token"},
	{Name: "openbao-recovery.age", Type: "openbao-recovery-share"},
	{Name: "gcp-kms-runtime.age", Type: "gcp-kms-runtime"},
	{Name: "gcp-kms-break-glass.age", Type: "gcp-kms-break-glass"},
}

// SeedFile is one file of an input or a generation: its slash-separated
// relative path, size and content digest.
type SeedFile struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// SeedInputManifest binds one delivered input directory. The deliverer writes
// it after the last byte landed, so a half-delivered tree never assembles.
type SeedInputManifest struct {
	Format string     `json:"format"`
	Files  []SeedFile `json:"files"`
}

// RootOfTrustItem is one sealed envelope's public description: name, type,
// size, digest and allowed public metadata. Nothing here opens it.
type RootOfTrustItem struct {
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	SizeBytes int64             `json:"size_bytes,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// RootOfTrustManifest describes the exact sealed set. Its digest is what a
// printed recovery sheet authorizes; Synthetic marks a set generated for
// exercise, which no sheet will ever authorize.
type RootOfTrustManifest struct {
	Format    string            `json:"format"`
	Recipient string            `json:"recipient"`
	Synthetic bool              `json:"synthetic,omitempty"`
	Items     []RootOfTrustItem `json:"items"`
}

// SeedSealed is the sealed set as the seed manifest binds it.
type SeedSealed struct {
	ManifestSHA256 string            `json:"manifest_sha256"`
	Recipient      string            `json:"recipient"`
	Synthetic      bool              `json:"synthetic,omitempty"`
	Items          []RootOfTrustItem `json:"items"`
}

// SeedManifest binds one generation: the backup point that published it, the
// foundation points it was assembled from with every state artifact's
// validation, every artifact and bootstrap file with its digest, the sealed
// set, and the closure digest over the parts that change only on promotion.
type SeedManifest struct {
	Format        string            `json:"format"`
	Generation    string            `json:"generation"`
	Point         string            `json:"point"`
	AssembledAt   string            `json:"assembled_at"`
	State         []ComponentResult `json:"state"`
	Artifacts     []SeedFile        `json:"artifacts"`
	Bootstrap     []SeedFile        `json:"bootstrap"`
	Sealed        SeedSealed        `json:"sealed"`
	References    []PointReference  `json:"references"`
	ClosureSHA256 string            `json:"closure_sha256"`
}

// seedClosure is the part of a generation that changes only when the
// substrate promotes a foundation or recovery material is activated.
type seedClosure struct {
	Artifacts []SeedFile `json:"artifacts"`
	Bootstrap []SeedFile `json:"bootstrap"`
	Sealed    string     `json:"sealed"`
}

func closureDigest(manifest SeedManifest) string {
	encoded, _ := json.Marshal(seedClosure{
		Artifacts: manifest.Artifacts, Bootstrap: manifest.Bootstrap,
		Sealed: manifest.Sealed.ManifestSHA256,
	})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// seedInputs is everything the assembler read and proved before it wrote a
// byte of the new generation.
type seedInputs struct {
	artifacts      []SeedFile
	bootstrap      []SeedFile
	sealed         RootOfTrustManifest
	sealedManifest string
	sealedDigest   string
}

// seedCapture is one assembled generation ready to publish: the tree, the
// tags a capsule carries and the facts the point records about it.
type seedCapture struct {
	source            captureSource
	components        []ComponentResult
	generation        string
	manifestSHA256    string
	rootOfTrustSHA256 string
	synthetic         bool
	category          string
}

// seedCaptureSource assembles the generation a seed capture publishes and
// returns it as the capture's source. Each destination is proved by reading
// the manifest back out of that repository after the write.
func seedCaptureSource(request BackupRequest, cfg BrokerConfig, env []string) (seedCapture, error) {
	for _, root := range []string{cfg.SeedRoot, cfg.SeedInputRoot} {
		if err := validateBrokerRoot(root); err != nil {
			return seedCapture{category: CategoryOwnership}, errors.New(sanitizeBrokerErr(err, err.Error()))
		}
	}
	dir, manifest, components, err := assembleSeed(request, cfg, env)
	if err != nil {
		return seedCapture{components: components, category: CategoryRuntime}, err
	}
	manifestDigest, err := fileDigest(filepath.Join(dir, seedManifestName))
	if err != nil {
		return seedCapture{components: components, category: CategoryRuntime}, errors.New("the seed manifest could not be read")
	}
	readbackRoot := filepath.Join(cfg.SeedRoot, seedReadbackDir)
	verify := func(config string, env []string, held kopiaSnapshot) error {
		if held.RootEntry.ObjectID == "" {
			return errors.New("the repository reported no capsule object")
		}
		readback := filepath.Join(readbackRoot, filepath.Base(config))
		if err := os.RemoveAll(readback); err != nil {
			return errors.New("the readback directory could not be cleared")
		}
		if err := os.MkdirAll(readback, 0o700); err != nil {
			return errors.New("the readback directory could not be created")
		}
		read := filepath.Join(readback, seedManifestName)
		if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config, "restore",
			held.RootEntry.ObjectID+"/"+seedManifestName, read); err != nil {
			return errors.New("kopia restore of the capsule manifest did not complete")
		}
		digest, err := fileDigest(read)
		if err != nil || digest != manifestDigest {
			return errors.New("the published capsule manifest did not read back")
		}
		return nil
	}
	return seedCapture{
		source: captureSource{
			path:       dir,
			sourcePath: filepath.Dir(dir),
			tags: []string{tagSeedGeneration + ":" + manifest.Generation,
				tagRootOfTrust + ":" + manifest.Sealed.ManifestSHA256},
			verify: verify,
		},
		components: components, generation: manifest.Generation, manifestSHA256: manifestDigest,
		rootOfTrustSHA256: manifest.Sealed.ManifestSHA256, synthetic: manifest.Sealed.Synthetic,
	}, nil
}

// assembleSeed builds one new generation from the referenced foundation
// points in a staging directory, verifies the whole tree against the
// manifest it just wrote, and only then selects it. A generation this point
// already assembled is reused, so a resumed publication carries the exact
// manifest a repository may already hold.
func assembleSeed(request BackupRequest, cfg BrokerConfig, env []string) (string, SeedManifest, []ComponentResult, error) {
	generations := filepath.Join(cfg.SeedRoot, seedGenerationsDir)
	artifactStore := filepath.Join(cfg.SeedRoot, seedStoreDir)
	for _, dir := range []string{generations, artifactStore} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", SeedManifest{}, nil, errors.New("the seed root could not be prepared")
		}
	}
	if retained := retainedGenerationForPoint(generations, request.Point); retained != "" {
		manifest, components, _, _, err := verifySeedTree(retained)
		if err != nil {
			return "", manifest, components, errors.New("the retained generation did not validate")
		}
		return retained, manifest, components, nil
	}
	inputs, err := readSeedInputs(cfg.SeedInputRoot)
	if err != nil {
		return "", SeedManifest{}, nil, err
	}
	now := cfg.Now().UTC()
	generation := now.Format(seedGenerationLayout)
	final := filepath.Join(generations, generation)
	if _, err := os.Lstat(final); err == nil {
		return "", SeedManifest{}, nil, errors.New("a generation with this identity already exists")
	} else if !os.IsNotExist(err) {
		return "", SeedManifest{}, nil, errors.New("the seed root could not be read")
	}
	staging := filepath.Join(generations, "."+request.Point+".tmp")
	if err := os.RemoveAll(staging); err != nil {
		return "", SeedManifest{}, nil, errors.New("the staging directory could not be cleared")
	}
	if err := os.MkdirAll(filepath.Join(staging, seedStateDir), 0o700); err != nil {
		return "", SeedManifest{}, nil, errors.New("the staging directory could not be created")
	}
	defer os.RemoveAll(staging)

	components, err := restoreSeedState(request.References, staging, cfg, env)
	if err != nil {
		return "", SeedManifest{}, components, err
	}
	artifactInput := filepath.Join(cfg.SeedInputRoot, SeedInputArtifacts)
	for _, file := range inputs.artifacts {
		entry := filepath.Join(artifactStore, file.SHA256)
		if err := ensureStoreEntry(filepath.Join(artifactInput, filepath.FromSlash(file.Path)), entry, file); err != nil {
			return "", SeedManifest{}, components, errors.New("an artifact could not be stored")
		}
		link := filepath.Join(staging, SeedInputArtifacts, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			return "", SeedManifest{}, components, errors.New("an artifact could not be linked")
		}
		if err := os.Link(entry, link); err != nil {
			return "", SeedManifest{}, components, errors.New("an artifact could not be linked")
		}
	}
	bootstrapInput := filepath.Join(cfg.SeedInputRoot, SeedInputBootstrap)
	for _, file := range inputs.bootstrap {
		if err := copyVerified(filepath.Join(bootstrapInput, filepath.FromSlash(file.Path)),
			filepath.Join(staging, SeedInputBootstrap, filepath.FromSlash(file.Path)), file.SHA256); err != nil {
			return "", SeedManifest{}, components, errors.New("a bootstrap file could not be copied")
		}
	}
	sealedInput := filepath.Join(cfg.SeedInputRoot, filepath.FromSlash(SeedInputSealed))
	sealedDir := filepath.Join(staging, filepath.FromSlash(SeedInputSealed))
	if err := copyVerified(inputs.sealedManifest, filepath.Join(sealedDir, seedManifestName), inputs.sealedDigest); err != nil {
		return "", SeedManifest{}, components, errors.New("the root-of-trust manifest could not be copied")
	}
	for _, item := range inputs.sealed.Items {
		if err := copyVerified(filepath.Join(sealedInput, item.Name), filepath.Join(sealedDir, item.Name), item.SHA256); err != nil {
			return "", SeedManifest{}, components, errors.New("a sealed envelope could not be copied")
		}
	}
	if err := writeJSON(filepath.Join(staging, filepath.FromSlash(seedReferenceFile)), request.References); err != nil {
		return "", SeedManifest{}, components, errors.New("the foundation references could not be written")
	}
	manifest := SeedManifest{
		Format: SeedManifestFormat, Generation: generation, Point: request.Point,
		AssembledAt: now.Format(time.RFC3339), State: components,
		Artifacts: inputs.artifacts, Bootstrap: inputs.bootstrap,
		Sealed: SeedSealed{
			ManifestSHA256: inputs.sealedDigest, Recipient: inputs.sealed.Recipient,
			Synthetic: inputs.sealed.Synthetic, Items: inputs.sealed.Items,
		},
		References: request.References,
	}
	manifest.ClosureSHA256 = closureDigest(manifest)
	if err := writeJSON(filepath.Join(staging, seedManifestName), manifest); err != nil {
		return "", SeedManifest{}, components, errors.New("the seed manifest could not be written")
	}
	// The generation is proved exactly the way a read-back capsule is proved,
	// before anything selects or publishes it.
	verified, checked, _, _, err := verifySeedTree(staging)
	if len(checked) == len(seedStateSpecs) {
		components = checked
	}
	if err != nil {
		return "", SeedManifest{}, components, errors.New("the assembled generation did not validate")
	}
	if err := os.Rename(staging, final); err != nil {
		return "", SeedManifest{}, components, errors.New("the generation could not be committed")
	}
	previous, err := selectSeedGeneration(cfg.SeedRoot, generation)
	if err != nil {
		return "", SeedManifest{}, components, errors.New("the generation could not be selected")
	}
	// Retention is best effort once the selection is durable: a leftover
	// directory or store entry is reclaimed by the next assembly.
	retainSeedGenerations(cfg.SeedRoot, generation, previous)
	return final, verified, components, nil
}

// restoreSeedState materializes every referenced fixed foundation point from
// the standard repository, proves it against its own manifest and the
// reference the control plane selected, and copies its state artifacts into
// the staging generation. The seed therefore carries exactly what the
// repositories hold, never a fresher local capture.
func restoreSeedState(references []PointReference, staging string, cfg BrokerConfig, env []string) ([]ComponentResult, error) {
	config := cfg.Repositories[DestinationMnemosyneSFTP]
	if config == "" {
		return nil, errors.New("this broker has no configured standard repository")
	}
	readback := filepath.Join(cfg.SeedRoot, seedReadbackDir, seedStateDir)
	if err := os.RemoveAll(readback); err != nil {
		return nil, errors.New("the readback directory could not be cleared")
	}
	defer os.RemoveAll(readback)
	var components []ComponentResult
	for _, reference := range references {
		if !IsFixedFoundation(reference.Source) {
			continue
		}
		stale := func(message string) ([]ComponentResult, error) {
			for _, component := range reference.Components {
				components = append(components, staleComponent(component, message))
			}
			return components, errors.New(message)
		}
		request := BackupRequest{
			Version: backupProtocol, Action: ActionReadback, Point: reference.Point,
			Source: reference.Source, Policy: contract.PolicyStandard,
			Destination: DestinationMnemosyneSFTP, Snapshot: reference.Destinations[0].Snapshot,
		}
		held, err := snapshotByPoint(cfg, env, config, request)
		if err != nil || held.ID != request.Snapshot || held.RootEntry.ObjectID == "" {
			return stale("the referenced " + reference.Source + " point is not available")
		}
		dest := filepath.Join(readback, reference.Source)
		if err := os.MkdirAll(readback, 0o700); err != nil {
			return stale("the readback directory could not be created")
		}
		if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config, "restore", held.RootEntry.ObjectID, dest); err != nil {
			return stale("the referenced " + reference.Source + " point could not be restored")
		}
		restored, err := validateFoundationTree(dest, reference.Point, reference.Source)
		if err != nil {
			return stale("the restored " + reference.Source + " point did not validate")
		}
		for i, component := range restored {
			if component != reference.Components[i] {
				return stale("the restored " + reference.Source + " point does not match its reference")
			}
			artifact, err := regularFileWithin(dest, component.Artifact)
			if err != nil {
				return stale("the restored " + reference.Source + " artifact is unusable")
			}
			if err := copyVerified(artifact, filepath.Join(staging, filepath.FromSlash(component.Artifact)), component.SHA256); err != nil {
				return stale("the " + reference.Source + " state could not be copied")
			}
			if err := os.Chtimes(filepath.Join(staging, filepath.FromSlash(component.Artifact)),
				time.Now(), mustParseTime(component.CapturedAt)); err != nil {
				return stale("the " + reference.Source + " state could not be timestamped")
			}
		}
		components = append(components, restored...)
	}
	return components, nil
}

func mustParseTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Now()
	}
	return parsed
}

// retainedGenerationForPoint returns the retained generation this point
// already assembled, or empty.
func retainedGenerationForPoint(generations, point string) string {
	entries, err := os.ReadDir(generations)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() || !ValidSeedGeneration(entry.Name()) {
			continue
		}
		var manifest SeedManifest
		dir := filepath.Join(generations, entry.Name())
		if readJSON(dir, seedManifestName, &manifest) == nil && manifest.Point == point {
			return dir
		}
	}
	return ""
}

// verifySeedReadback proves one capsule materialized from a repository is the
// generation this point published and returns its manifest digest.
func verifySeedReadback(dest, point string, cfg BrokerConfig) (string, []ComponentResult, error) {
	manifest, components, _, _, err := verifySeedTree(dest)
	if err != nil {
		return "", components, err
	}
	if manifest.Point != point {
		return "", components, errors.New("the repository returned a capsule of another point")
	}
	digest, err := fileDigest(filepath.Join(dest, seedManifestName))
	if err != nil {
		return "", components, err
	}
	return digest, components, nil
}

// readSeedInputs proves every delivered input against its own manifest before
// assembly starts, so a missing, extra, half-delivered or changed file fails
// the assembly without a byte of the new generation being written.
func readSeedInputs(root string) (seedInputs, error) {
	var inputs seedInputs
	var err error
	if inputs.artifacts, err = readSeedInputManifest(filepath.Join(root, SeedInputArtifacts)); err != nil {
		return inputs, fmt.Errorf("the artifact closure input is unusable: %w", err)
	}
	if inputs.bootstrap, err = readSeedInputManifest(filepath.Join(root, SeedInputBootstrap)); err != nil {
		return inputs, fmt.Errorf("the bootstrap package input is unusable: %w", err)
	}
	sealedDir := filepath.Join(root, filepath.FromSlash(SeedInputSealed))
	inputs.sealed, inputs.sealedManifest, inputs.sealedDigest, err = readRootOfTrust(sealedDir)
	if err != nil {
		return inputs, fmt.Errorf("the sealed root-of-trust input is unusable: %w", err)
	}
	if err := checkRootOfTrustFiles(sealedDir, inputs.sealed); err != nil {
		return inputs, fmt.Errorf("the sealed root-of-trust input is unusable: %w", err)
	}
	return inputs, nil
}

func readSeedInputManifest(dir string) ([]SeedFile, error) {
	var manifest SeedInputManifest
	if err := readJSON(dir, seedManifestName, &manifest); err != nil {
		return nil, err
	}
	if manifest.Format != SeedInputFormat {
		return nil, errors.New("unknown input manifest format")
	}
	if len(manifest.Files) == 0 {
		return nil, errors.New("the input manifest names no file")
	}
	files := append([]SeedFile(nil), manifest.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	seen := map[string]bool{}
	for _, file := range files {
		if err := validateSeedPath(file.Path); err != nil {
			return nil, err
		}
		if seen[file.Path] {
			return nil, errors.New("the input manifest names a file twice")
		}
		seen[file.Path] = true
		if err := checkSeedFile(dir, file); err != nil {
			return nil, err
		}
	}
	if err := checkExactTree(dir, seen); err != nil {
		return nil, err
	}
	return files, nil
}

// checkExactTree proves a bound input holds exactly the files its manifest
// names: no extra regular file, no symlink and no other entry anywhere beneath
// it. A delivered artifact the manifest does not yet name would otherwise be
// silently left out and a stale closure selected as complete.
func checkExactTree(dir string, named map[string]bool) error {
	root := filepath.Clean(dir)
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			return errors.New("an input holds a symlink")
		case entry.IsDir():
			return nil
		case !entry.Type().IsRegular():
			return errors.New("an input holds an entry that is not a file or directory")
		case rel == seedManifestName || named[rel]:
			return nil
		}
		return errors.New("an input holds a file its manifest does not name")
	})
}

// readRootOfTrust reads the sealed set's own manifest and returns it with the
// manifest path and digest. The digest is what the seed manifest binds and what
// a printed sheet authorizes.
func readRootOfTrust(dir string) (RootOfTrustManifest, string, string, error) {
	var manifest RootOfTrustManifest
	if err := readJSON(dir, seedManifestName, &manifest); err != nil {
		return manifest, "", "", err
	}
	if err := validateRootOfTrust(manifest); err != nil {
		return manifest, "", "", err
	}
	path, err := regularFileWithin(dir, seedManifestName)
	if err != nil {
		return manifest, "", "", err
	}
	digest, err := fileDigest(path)
	if err != nil {
		return manifest, "", "", err
	}
	return manifest, path, digest, nil
}

func validateRootOfTrust(manifest RootOfTrustManifest) error {
	if manifest.Format != RootOfTrustFormat {
		return errors.New("unknown root-of-trust manifest format")
	}
	if manifest.Recipient == "" {
		return errors.New("the root-of-trust manifest names no recipient")
	}
	if len(manifest.Items) != len(RootOfTrustItems) {
		return errors.New("the sealed set is not the five fundamental items")
	}
	for i, item := range manifest.Items {
		if item.Name != RootOfTrustItems[i].Name || item.Type != RootOfTrustItems[i].Type {
			return errors.New("the sealed set does not name the five fundamental items in order")
		}
		if item.SizeBytes <= 0 || !digestRE.MatchString(item.SHA256) {
			return errors.New("a sealed item records no size or digest")
		}
	}
	return nil
}

// checkRootOfTrustFiles proves the sealed input is exactly its manifest plus
// the five envelopes it names, at their recorded sizes and digests.
func checkRootOfTrustFiles(dir string, manifest RootOfTrustManifest) error {
	named := map[string]bool{}
	for _, item := range manifest.Items {
		if err := checkSeedFile(dir, SeedFile{Path: item.Name, SizeBytes: item.SizeBytes, SHA256: item.SHA256}); err != nil {
			return err
		}
		named[item.Name] = true
	}
	return checkExactTree(dir, named)
}

func sameRootOfTrustItems(a, b []RootOfTrustItem) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Type != b[i].Type ||
			a[i].SizeBytes != b[i].SizeBytes || a[i].SHA256 != b[i].SHA256 ||
			len(a[i].Metadata) != len(b[i].Metadata) {
			return false
		}
		for key, value := range a[i].Metadata {
			if b[i].Metadata[key] != value {
				return false
			}
		}
	}
	return true
}

// validateSeedPath bounds a manifest path: relative, clean, slash-separated,
// never the manifest itself and never escaping its directory.
func validateSeedPath(path string) error {
	if path == "" || path == seedManifestName || strings.HasPrefix(path, "/") ||
		strings.Contains(path, "\\") || path != filepath.ToSlash(filepath.Clean(path)) ||
		path == "." || path == ".." || strings.HasPrefix(path, "../") {
		return errors.New("a manifest path is not a bounded relative path")
	}
	return nil
}

// checkSeedFile proves one manifest entry: a regular file reached without a
// symlink, of exactly the recorded size and digest.
func checkSeedFile(dir string, file SeedFile) error {
	if file.SizeBytes <= 0 || !digestRE.MatchString(file.SHA256) {
		return errors.New("a manifest entry records no size or digest")
	}
	path, err := regularFileWithin(dir, file.Path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() != file.SizeBytes {
		return errors.New("a file does not have its recorded size")
	}
	digest, err := fileDigest(path)
	if err != nil {
		return err
	}
	if digest != file.SHA256 {
		return errors.New("a file does not have its recorded digest")
	}
	return nil
}

// verifySeedTree proves one generation directory against the manifest inside
// it: every named file present with its size and digest, no file the manifest
// does not name, every state artifact valid for its format, the sealed set
// matching its own manifest, the reference file matching the manifest and the
// closure digest recomputing. Assembly runs it before selecting a generation
// and a read-back runs it on what came out of a repository, so both prove the
// same thing. The state components come back with stale markers on failure.
func verifySeedTree(root string) (SeedManifest, []ComponentResult, int, int64, error) {
	var manifest SeedManifest
	if err := readJSON(root, seedManifestName, &manifest); err != nil {
		return manifest, nil, 0, 0, err
	}
	if manifest.Format != SeedManifestFormat || !ValidSeedGeneration(manifest.Generation) ||
		!runIDRE.MatchString(manifest.Point) {
		return manifest, nil, 0, 0, errors.New("the seed manifest is unusable")
	}
	if len(manifest.State) != len(seedStateSpecs) {
		return manifest, nil, 0, 0, errors.New("the seed manifest does not name every state capture")
	}
	components := append([]ComponentResult(nil), manifest.State...)
	if validateComponents(components, seedStateSpecs) != nil || !completeComponents(components, seedStateSpecs) {
		return manifest, nil, 0, 0, errors.New("the seed manifest has an unexpected state capture")
	}
	if err := validateRootOfTrust(RootOfTrustManifest{
		Format: RootOfTrustFormat, Recipient: manifest.Sealed.Recipient, Items: manifest.Sealed.Items,
	}); err != nil {
		return manifest, components, 0, 0, err
	}
	if !digestRE.MatchString(manifest.Sealed.ManifestSHA256) {
		return manifest, components, 0, 0, errors.New("the seed manifest binds no root-of-trust manifest digest")
	}
	if err := validateReferences(manifest.References); err != nil {
		return manifest, components, 0, 0, err
	}
	// The state a generation carries is exactly what its references validated.
	stateIndex := 0
	for _, reference := range manifest.References {
		if !IsFixedFoundation(reference.Source) {
			continue
		}
		for _, component := range reference.Components {
			if component != components[stateIndex] {
				return manifest, components, 0, 0, errors.New("the seed state does not match its references")
			}
			stateIndex++
		}
	}
	if manifest.ClosureSHA256 != closureDigest(manifest) {
		return manifest, components, 0, 0, errors.New("the closure digest does not match the manifest")
	}
	if len(manifest.Artifacts) == 0 || len(manifest.Bootstrap) == 0 {
		return manifest, components, 0, 0, errors.New("the seed manifest names no artifact closure or bootstrap package")
	}
	// The checked set is every file the manifest names; the walk proves the
	// tree holds exactly that set and nothing else.
	expected := map[string]SeedFile{}
	add := func(file SeedFile) error {
		if err := validateSeedPath(file.Path); err != nil {
			return err
		}
		if _, duplicate := expected[file.Path]; duplicate {
			return errors.New("the seed manifest names a file twice")
		}
		expected[file.Path] = file
		return nil
	}
	for _, component := range components {
		if err := add(SeedFile{Path: component.Artifact, SizeBytes: component.SizeBytes, SHA256: component.SHA256}); err != nil {
			return manifest, components, 0, 0, err
		}
	}
	for _, file := range manifest.Artifacts {
		if err := add(SeedFile{Path: SeedInputArtifacts + "/" + file.Path, SizeBytes: file.SizeBytes, SHA256: file.SHA256}); err != nil {
			return manifest, components, 0, 0, err
		}
	}
	for _, file := range manifest.Bootstrap {
		if err := add(SeedFile{Path: SeedInputBootstrap + "/" + file.Path, SizeBytes: file.SizeBytes, SHA256: file.SHA256}); err != nil {
			return manifest, components, 0, 0, err
		}
	}
	for _, item := range manifest.Sealed.Items {
		if err := add(SeedFile{Path: SeedInputSealed + "/" + item.Name, SizeBytes: item.SizeBytes, SHA256: item.SHA256}); err != nil {
			return manifest, components, 0, 0, err
		}
	}
	sealedManifest := SeedInputSealed + "/" + seedManifestName
	if err := add(SeedFile{Path: sealedManifest, SizeBytes: -1, SHA256: manifest.Sealed.ManifestSHA256}); err != nil {
		return manifest, components, 0, 0, err
	}
	if err := add(SeedFile{Path: seedReferenceFile, SizeBytes: -1}); err != nil {
		return manifest, components, 0, 0, err
	}
	seen := map[string]bool{}
	cleanRoot := filepath.Clean(root)
	walkErr := filepath.WalkDir(cleanRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == cleanRoot {
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			return errors.New("the generation holds a symlink")
		case entry.IsDir():
			return nil
		case !entry.Type().IsRegular():
			return errors.New("the generation holds an entry that is not a file or directory")
		}
		if rel == seedManifestName {
			return nil
		}
		if _, named := expected[rel]; !named {
			return errors.New("the generation holds a file the manifest does not name")
		}
		seen[rel] = true
		return nil
	})
	if walkErr != nil {
		return manifest, components, 0, 0, walkErr
	}
	files, total := 0, int64(0)
	for rel, file := range expected {
		if !seen[rel] {
			return manifest, components, 0, 0, errors.New("the generation is missing a file the manifest names")
		}
		path, err := regularFileWithin(root, rel)
		if err != nil {
			return manifest, components, 0, 0, err
		}
		info, err := os.Stat(path)
		if err != nil {
			return manifest, components, 0, 0, err
		}
		if file.SizeBytes >= 0 && info.Size() != file.SizeBytes {
			return manifest, components, 0, 0, errors.New("a file does not have its recorded size")
		}
		if file.SHA256 != "" {
			digest, err := fileDigest(path)
			if err != nil {
				return manifest, components, 0, 0, err
			}
			if digest != file.SHA256 {
				return manifest, components, 0, 0, errors.New("a file does not have its recorded digest")
			}
		}
		files++
		total += info.Size()
	}
	var references []PointReference
	if err := readJSON(root, seedReferenceFile, &references); err != nil {
		return manifest, components, 0, 0, err
	}
	if len(references) != len(manifest.References) {
		return manifest, components, 0, 0, errors.New("the foundation references do not match the manifest")
	}
	for i := range references {
		if !sameReference(references[i], manifest.References[i]) {
			return manifest, components, 0, 0, errors.New("the foundation references do not match the manifest")
		}
	}
	var sealed RootOfTrustManifest
	if err := readJSON(root, sealedManifest, &sealed); err != nil {
		return manifest, components, 0, 0, err
	}
	if sealed.Format != RootOfTrustFormat || sealed.Recipient != manifest.Sealed.Recipient ||
		sealed.Synthetic != manifest.Sealed.Synthetic || !sameRootOfTrustItems(sealed.Items, manifest.Sealed.Items) {
		return manifest, components, 0, 0, errors.New("the sealed set does not match the manifest")
	}
	for i, spec := range seedStateSpecs {
		artifact, err := regularFileWithin(root, spec.Artifact)
		if err == nil {
			err = validateFoundationArtifact(spec, artifact)
		}
		if err != nil {
			components[i] = staleComponent(components[i], "the "+spec.ID+" state capture is stale")
			return manifest, components, 0, 0, err
		}
	}
	return manifest, components, files, total, nil
}

// selectSeedGeneration atomically points the selected link at a complete
// generation and keeps the one it replaced as the previous generation. The
// links are relative so a copied seed root stays coherent.
//
// The selected link moves last. The previous link is rewritten first, so a
// failure there changes nothing that is selected; and if the selected swap
// itself fails, the previous link is put back, so an error from here always
// means the generation that was selected before still is.
func selectSeedGeneration(seedRoot, generation string) (string, error) {
	previous := ""
	if current, err := os.Readlink(filepath.Join(seedRoot, seedSelectedLink)); err == nil {
		if name := filepath.Base(current); ValidSeedGeneration(name) && name != generation {
			previous = name
		}
	}
	formerPrevious, _ := os.Readlink(filepath.Join(seedRoot, seedPreviousLink))
	if previous != "" {
		if err := swapLink(seedRoot, seedPreviousLink, filepath.Join(seedGenerationsDir, previous)); err != nil {
			return "", err
		}
	}
	if err := swapLink(seedRoot, seedSelectedLink, filepath.Join(seedGenerationsDir, generation)); err != nil {
		if previous != "" && formerPrevious != "" {
			swapLink(seedRoot, seedPreviousLink, formerPrevious)
		} else if previous != "" {
			os.Remove(filepath.Join(seedRoot, seedPreviousLink))
		}
		return "", err
	}
	return previous, nil
}

func swapLink(dir, name, to string) error {
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.Symlink(to, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// retainSeedGenerations removes every generation directory other than the
// retained ones - including the staging leftovers of interrupted assemblies -
// and then every store entry no retained manifest references. The store is
// left alone when a retained manifest cannot be read, so an unreadable
// previous generation never causes the selected one to lose an artifact.
func retainSeedGenerations(seedRoot string, retained ...string) {
	keep := map[string]bool{}
	for _, generation := range retained {
		if generation != "" {
			keep[generation] = true
		}
	}
	generations := filepath.Join(seedRoot, seedGenerationsDir)
	entries, err := os.ReadDir(generations)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !keep[entry.Name()] {
			os.RemoveAll(filepath.Join(generations, entry.Name()))
		}
	}
	referenced := map[string]bool{}
	for generation := range keep {
		var manifest SeedManifest
		if err := readJSON(filepath.Join(generations, generation), seedManifestName, &manifest); err != nil {
			return
		}
		for _, file := range manifest.Artifacts {
			referenced[file.SHA256] = true
		}
	}
	artifactStore := filepath.Join(seedRoot, seedStoreDir)
	stored, err := os.ReadDir(artifactStore)
	if err != nil {
		return
	}
	for _, entry := range stored {
		if !referenced[entry.Name()] {
			os.RemoveAll(filepath.Join(artifactStore, entry.Name()))
		}
	}
}

// ensureStoreEntry places one artifact in the content-addressed store under
// its digest. An entry already present is reused: retained generations link
// the same inode, so an unchanged OCI archive is stored once.
func ensureStoreEntry(source, entry string, file SeedFile) error {
	if info, err := os.Lstat(entry); err == nil {
		if info.Mode().IsRegular() && info.Size() == file.SizeBytes {
			return nil
		}
		if err := os.Remove(entry); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return copyVerified(source, entry, file.SHA256)
}

// copyVerified copies one file while hashing it and commits the copy only when
// the digest is the recorded one, so an input that changed between the
// manifest check and the copy can never enter a generation.
func copyVerified(source, dest, sha string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	tmp := dest + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	sum := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, sum), in)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(tmp)
		return errors.Join(copyErr, closeErr)
	}
	if hex.EncodeToString(sum.Sum(nil)) != sha {
		os.Remove(tmp)
		return errors.New("a file changed while it was copied")
	}
	return os.Rename(tmp, dest)
}

func readJSON(dir, name string, into any) error {
	path, err := regularFileWithin(dir, name)
	if err != nil {
		return err
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%s is not a usable manifest", name)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("%s is not a usable manifest", name)
	}
	return nil
}

func writeJSON(path string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o600)
}

// WriteSeedInputManifest binds one delivered input directory: every regular
// file beneath it with its size and digest. The deliverer runs it after the
// last byte landed. A symlink or any other entry refuses the manifest, because
// a generation may hold only files it can hash.
func WriteSeedInputManifest(dir string) error {
	root := filepath.Clean(dir)
	var files []SeedFile
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			return errors.New("an input directory may not hold a symlink")
		case entry.IsDir():
			return nil
		case !entry.Type().IsRegular():
			return errors.New("an input directory may hold only files and directories")
		case rel == seedManifestName:
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() == 0 {
			return errors.New("an input directory may not hold an empty file")
		}
		digest, err := fileDigest(path)
		if err != nil {
			return err
		}
		files = append(files, SeedFile{Path: rel, SizeBytes: info.Size(), SHA256: digest})
		return nil
	})
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("the input directory holds no file")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return writeJSON(filepath.Join(root, seedManifestName), SeedInputManifest{Format: SeedInputFormat, Files: files})
}

// WriteSyntheticRootOfTrust generates a complete sealed set of random bytes
// and its manifest, labelled synthetic. It lets assembly, publication and
// read-back be exercised end to end without any real fundamental material:
// no sheet will ever authorize this manifest's digest. It writes only into a
// directory that does not exist yet or holds nothing, because the same path
// later holds the real envelopes and an accidental invocation must never
// replace them with random bytes.
func WriteSyntheticRootOfTrust(dir string) error {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return errors.New("refusing to write synthetic material into a directory that is not empty")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	manifest := RootOfTrustManifest{Format: RootOfTrustFormat, Recipient: "synthetic", Synthetic: true}
	for _, item := range RootOfTrustItems {
		body := make([]byte, 512)
		if _, err := rand.Read(body); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, item.Name), body, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		manifest.Items = append(manifest.Items, RootOfTrustItem{
			Name: item.Name, Type: item.Type, SizeBytes: int64(len(body)),
			SHA256: hex.EncodeToString(sum[:]), Metadata: map[string]string{"synthetic": "true"},
		})
	}
	return writeJSON(filepath.Join(dir, seedManifestName), manifest)
}

// SyntheticSeedReferences is what the control plane would select for a seed
// capture with nothing real behind it: one reference per foundation source,
// with snapshot identities and component metadata derived from the sealed
// set's manifest digest and the time, so two exercises never collide. It
// exercises the recording path and the recovery-root activation gate without
// a repository, a credential or a capture.
func SyntheticSeedReferences(rootOfTrustSHA256 string, now time.Time) []PointReference {
	stamp := now.UTC().Format(seedGenerationLayout)
	derive := func(label string) string {
		sum := sha256.Sum256([]byte("synthetic:" + label + ":" + rootOfTrustSHA256 + ":" + stamp))
		return hex.EncodeToString(sum[:])
	}
	var references []PointReference
	for _, source := range FoundationSources {
		reference := PointReference{Source: source, Point: derive("point:" + source)[:32]}
		for _, destination := range Destinations {
			reference.Destinations = append(reference.Destinations, ReferenceSnapshot{
				Destination: destination, Snapshot: "synthetic-" + destination + "-" + derive(source + ":" + destination)[:12],
			})
		}
		for _, spec := range foundationComponentSpecs[source] {
			reference.Components = append(reference.Components, ComponentResult{
				Component: spec.ID, Format: spec.Format, Artifact: spec.Artifact,
				Validation: spec.Validation, Outcome: statusSucceeded,
				CapturedAt: now.UTC().Format(time.RFC3339), SizeBytes: 4096,
				SHA256: derive("artifact:" + spec.ID),
			})
		}
		references = append(references, reference)
	}
	return references
}

// SeedStateComponents flattens the referenced fixed foundations' components
// into the state a seed generation carries, in foundation order.
func SeedStateComponents(references []PointReference) []ComponentResult {
	var components []ComponentResult
	for _, reference := range references {
		if IsFixedFoundation(reference.Source) {
			components = append(components, reference.Components...)
		}
	}
	return components
}
