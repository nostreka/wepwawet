// Package installationsecret materializes supplied and imported passwords into
// the credential directory of one application or agent installation on a user
// executor.
// Values enter only at this local boundary; the manifest, receipts, operation
// results and central state carry aliases and generations instead.
package installationsecret

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	receiptName  = ".wepwawet-secrets.json"
	manifestName = "manifest.json"
	schema       = 1
)

type receipt struct {
	Deployment   string `json:"deployment"`
	Installation string `json:"installation"`
}

// Manifest is the value-free index a consumer reads from current/manifest.json.
type Manifest struct {
	Schema       int                      `json:"schema"`
	Deployment   string                   `json:"deployment"`
	Installation string                   `json:"installation"`
	Generation   int                      `json:"generation"`
	Secrets      map[string]ManifestEntry `json:"secrets"`
}

// ManifestEntry names the file of one alias, the declared secret it holds and
// that secret's authority generation, so a consumer can skip an unchanged
// credential and notice a rebound alias.
type ManifestEntry struct {
	File                string `json:"file"`
	Secret              string `json:"secret"`
	AuthorityGeneration int    `json:"authority_generation"`
}

// Secret is one alias to materialize: the declared secret identity, its
// generation and the value.
type Secret struct {
	ID         string
	Generation int
	Value      string
}

// Selection is the value-free identity one alias holds.
type Selection struct {
	Secret     string
	Generation int
}

// State is sanitized readback of the selected generation.
type State struct {
	Generation int
	Secrets    map[string]Selection
	Path       string
}

// Root is the Wepwawet-owned credential directory of one installation.
func Root(home, deployment, installation string) string {
	return filepath.Join(home, ".config", "wepwawet", "installations", deployment, installation, "secrets")
}

// AgentAlias is the stable path an agent configuration reads its secrets
// through. It links to the root of the one agent installation on this
// executor, so the same bundle names the same file on every host.
func AgentAlias(home string) string {
	return filepath.Join(home, ".config", "wepwawet", "agent-secrets")
}

// Materialize writes every alias into one new immutable generation directory
// and selects it atomically. An already selected generation holding exactly
// the requested aliases, generations and values is kept as it stands. For an
// agent installation it also ensures AgentAlias selects this root, refusing an
// unmanaged path or another installation's link before writing anything.
func Materialize(home, deployment, installation string, agent bool, secrets map[string]Secret) (State, error) {
	if agent {
		if _, err := agentAliasOwned(home, deployment, installation); err != nil {
			return State{}, err
		}
	}
	state, err := materialize(home, deployment, installation, secrets)
	if err != nil || !agent {
		return state, err
	}
	if err := linkAgentAlias(home, deployment, installation); err != nil {
		return State{}, err
	}
	return state, nil
}

func materialize(home, deployment, installation string, secrets map[string]Secret) (State, error) {
	if err := contract.ValidIdent(deployment); err != nil {
		return State{}, fmt.Errorf("deployment: %w", err)
	}
	if err := contract.ValidIdent(installation); err != nil {
		return State{}, fmt.Errorf("installation: %w", err)
	}
	if len(secrets) == 0 {
		return State{}, errors.New("no installation secret to materialize")
	}
	for alias, secret := range secrets {
		if err := contract.ValidSecretID(alias); err != nil {
			return State{}, fmt.Errorf("alias %q: %w", alias, err)
		}
		if err := contract.ValidSecretID(secret.ID); err != nil {
			return State{}, fmt.Errorf("alias %q secret: %w", alias, err)
		}
		if secret.Generation <= 0 || strings.TrimSpace(secret.Value) == "" || strings.ContainsAny(secret.Value, "\r\n") {
			return State{}, fmt.Errorf("alias %q has no generation or its value is empty or multi-line", alias)
		}
	}
	root := Root(home, deployment, installation)
	if err := ensureRoot(root, deployment, installation); err != nil {
		return State{}, err
	}
	generations := filepath.Join(root, "generations")
	if err := ensureDirectory(generations); err != nil {
		return State{}, err
	}
	selector := filepath.Join(root, "current")
	if current, ok := selected(selector, deployment, installation, secrets); ok {
		return finishSelection(root, deployment, installation, current, secrets)
	}
	next, err := nextGeneration(generations)
	if err != nil {
		return State{}, err
	}
	name := strconv.Itoa(next)
	stage, err := os.MkdirTemp(generations, ".staging-")
	if err != nil {
		return State{}, err
	}
	defer os.RemoveAll(stage)
	manifest := Manifest{Schema: schema, Deployment: deployment, Installation: installation,
		Generation: next, Secrets: map[string]ManifestEntry{}}
	for alias, secret := range secrets {
		if err := os.WriteFile(filepath.Join(stage, alias), []byte(secret.Value+"\n"), 0o600); err != nil {
			return State{}, err
		}
		manifest.Secrets[alias] = ManifestEntry{File: alias, Secret: secret.ID, AuthorityGeneration: secret.Generation}
	}
	if err := writeJSON(filepath.Join(stage, manifestName), manifest); err != nil {
		return State{}, err
	}
	if err := os.Rename(stage, filepath.Join(generations, name)); err != nil {
		return State{}, err
	}
	if info, err := os.Lstat(selector); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return State{}, fmt.Errorf("refusing to replace unmanaged selector %s", selector)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return State{}, err
	}
	staged := selector + ".selecting"
	_ = os.Remove(staged)
	if err := os.Symlink(filepath.Join("generations", name), staged); err != nil {
		return State{}, err
	}
	if err := os.Rename(staged, selector); err != nil {
		_ = os.Remove(staged)
		return State{}, err
	}
	return finishSelection(root, deployment, installation, next, secrets)
}

// A crash can leave previous values on disk after current has already moved.
// Complete cleanup on replay too, and only for this installation's old receipts.
func finishSelection(root, deployment, installation string, current int, secrets map[string]Secret) (State, error) {
	generations := filepath.Join(root, "generations")
	entries, err := os.ReadDir(generations)
	if err != nil {
		return State{}, err
	}
	for _, entry := range entries {
		n, err := strconv.Atoi(entry.Name())
		if !entry.IsDir() || err != nil || n <= 0 || n >= current || entry.Name() != strconv.Itoa(n) {
			continue
		}
		old := filepath.Join(generations, entry.Name())
		manifest, ok := generationManifest(old, deployment, installation)
		if !ok || manifest.Generation != n {
			continue
		}
		files, err := os.ReadDir(old)
		if err != nil {
			return State{}, err
		}
		for _, file := range files {
			if !file.Type().IsRegular() || (file.Name() != manifestName && manifest.Secrets[file.Name()].File != file.Name()) {
				return State{}, fmt.Errorf("refusing to remove unmanaged file in secret generation %d", n)
			}
		}
		for _, file := range files {
			if file.Name() != manifestName {
				if err := os.Remove(filepath.Join(old, file.Name())); err != nil {
					return State{}, err
				}
			}
		}
		if err := os.Remove(filepath.Join(old, manifestName)); err != nil {
			return State{}, err
		}
		if err := os.Remove(old); err != nil {
			return State{}, err
		}
	}
	return State{Generation: current, Secrets: selectionsOf(secrets), Path: root}, nil
}

// Remove deletes the credential directory of one installation. An absent root
// is already removed; an unmanaged one is refused. AgentAlias is unlinked only
// while it selects this installation.
func Remove(home, deployment, installation string) error {
	if err := contract.ValidIdent(deployment); err != nil {
		return fmt.Errorf("deployment: %w", err)
	}
	if err := contract.ValidIdent(installation); err != nil {
		return fmt.Errorf("installation: %w", err)
	}
	if err := unlinkAgentAlias(home, deployment, installation); err != nil {
		return err
	}
	root := Root(home, deployment, installation)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := ensureRoot(root, deployment, installation); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != receiptName && entry.Name() != "current" && entry.Name() != "generations" &&
			!strings.HasPrefix(entry.Name(), "current.") {
			return fmt.Errorf("refusing to remove installation secrets with unmanaged path %s", entry.Name())
		}
	}
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	// The installation and deployment directories are only containers for
	// this root; drop them when nothing else lives there.
	_ = os.Remove(filepath.Dir(root))
	_ = os.Remove(filepath.Dir(filepath.Dir(root)))
	return nil
}

func generationManifest(dir, deployment, installation string) (Manifest, bool) {
	var manifest Manifest
	path := filepath.Join(dir, manifestName)
	info, err := os.Lstat(path)
	valid := err == nil && info.Mode().IsRegular() && readJSON(path, &manifest) == nil &&
		manifest.Schema == schema && manifest.Deployment == deployment &&
		manifest.Installation == installation && manifest.Generation > 0
	return manifest, valid
}

// selected reports whether the current generation already holds exactly the
// requested aliases with matching generations, values and modes.
func selected(selector, deployment, installation string, secrets map[string]Secret) (int, bool) {
	link, err := os.Readlink(selector)
	if err != nil || filepath.Dir(link) != "generations" || filepath.Clean(link) != link {
		return 0, false
	}
	dir := filepath.Join(filepath.Dir(selector), link)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return 0, false
	}
	manifest, ok := generationManifest(dir, deployment, installation)
	if !ok || filepath.Base(link) != strconv.Itoa(manifest.Generation) || len(manifest.Secrets) != len(secrets) {
		return 0, false
	}
	for alias, secret := range secrets {
		entry, ok := manifest.Secrets[alias]
		if !ok || entry.File != alias || entry.Secret != secret.ID || entry.AuthorityGeneration != secret.Generation {
			return 0, false
		}
		path := filepath.Join(dir, alias)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return 0, false
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != secret.Value+"\n" {
			return 0, false
		}
	}
	return manifest.Generation, true
}

func nextGeneration(generations string) (int, error) {
	entries, err := os.ReadDir(generations)
	if err != nil {
		return 0, err
	}
	highest := 0
	for _, entry := range entries {
		if number, err := strconv.Atoi(entry.Name()); err == nil && number > highest {
			highest = number
		}
	}
	return highest + 1, nil
}

func selectionsOf(secrets map[string]Secret) map[string]Selection {
	out := make(map[string]Selection, len(secrets))
	for alias, secret := range secrets {
		out[alias] = Selection{Secret: secret.ID, Generation: secret.Generation}
	}
	return out
}

func ensureRoot(root, deployment, installation string) error {
	if info, err := os.Lstat(root); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged installation secrets root %s", root)
		}
		var recorded receipt
		if err := readJSON(filepath.Join(root, receiptName), &recorded); err != nil ||
			recorded.Deployment != deployment || recorded.Installation != installation {
			return fmt.Errorf("refusing unmanaged installation secrets root %s", root)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".secrets.staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := writeJSON(filepath.Join(stage, receiptName), receipt{Deployment: deployment, Installation: installation}); err != nil {
		return err
	}
	if err := os.Rename(stage, root); err != nil {
		if _, statErr := os.Stat(root); statErr == nil {
			return ensureRoot(root, deployment, installation)
		}
		return err
	}
	return nil
}

// agentAliasOwned reports whether AgentAlias already selects this
// installation. An absent alias is free; any other path is refused.
func agentAliasOwned(home, deployment, installation string) (bool, error) {
	alias := AgentAlias(home)
	info, err := os.Lstat(alias)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if link, err := os.Readlink(alias); err == nil && info.Mode()&os.ModeSymlink != 0 &&
		link == agentAliasTarget(deployment, installation) {
		return true, nil
	}
	return false, fmt.Errorf("refusing to replace %s: it is unmanaged or selects another installation", alias)
}

func linkAgentAlias(home, deployment, installation string) error {
	owned, err := agentAliasOwned(home, deployment, installation)
	if err != nil || owned {
		return err
	}
	alias := AgentAlias(home)
	staged := alias + ".linking"
	_ = os.Remove(staged)
	if err := os.Symlink(agentAliasTarget(deployment, installation), staged); err != nil {
		return err
	}
	if err := os.Rename(staged, alias); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}

func unlinkAgentAlias(home, deployment, installation string) error {
	alias := AgentAlias(home)
	if link, err := os.Readlink(alias); err != nil || link != agentAliasTarget(deployment, installation) {
		return nil
	}
	if err := os.Remove(alias); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// agentAliasTarget is relative to the alias directory, so the link selects the
// same root wherever the home directory lives.
func agentAliasTarget(deployment, installation string) string {
	return filepath.Join("installations", deployment, installation, "secrets")
}

func ensureDirectory(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged installation secrets directory %s", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		if _, statErr := os.Lstat(path); statErr == nil {
			return ensureDirectory(path)
		}
		return err
	}
	return nil
}

func writeJSON(path string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o600)
}

func readJSON(path string, value any) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, value)
}
