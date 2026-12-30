// Package subjectbinding materializes the closed credentials owned by an
// enrolled user executor. Values enter only at this local boundary; receipts,
// operation results and central state carry generations and paths instead.
package subjectbinding

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	OneDev      = "onedev"
	receiptName = ".wepwawet-binding.json"
)

type receipt struct {
	Binding    string `json:"binding"`
	Generation int    `json:"generation,omitempty"`
}

// State is sanitized readback of the selected credential generation.
type State struct {
	Binding    string `json:"binding"`
	Generation int    `json:"generation"`
	Path       string `json:"path"`
	Removed    bool   `json:"removed,omitempty"`
}

func known(binding string) bool {
	return binding == OneDev
}

// Root is the Wepwawet-owned directory of one subject credential.
func Root(home, binding string) string {
	return filepath.Join(home, ".config", "wepwawet", "bindings", binding)
}

// TokenPath is the stable path a consumer reads. The current selector moves
// atomically between immutable generation directories.
func TokenPath(home, binding string) string {
	return filepath.Join(Root(home, binding), "current", "token")
}

// Materialize writes one authority generation and selects it atomically.
func Materialize(home, binding string, generation int, value string) (State, error) {
	if !known(binding) || generation <= 0 {
		return State{}, errors.New("unsupported subject binding")
	}
	if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n") {
		return State{}, errors.New("subject credential is empty or contains a newline")
	}
	root := Root(home, binding)
	if err := ensureRoot(root, binding); err != nil {
		return State{}, err
	}
	generations := filepath.Join(root, "generations")
	if err := ensureDirectory(generations); err != nil {
		return State{}, err
	}
	name := strconv.Itoa(generation)
	target := filepath.Join(generations, name)
	if err := ensureGeneration(generations, target, binding, generation, value); err != nil {
		return State{}, err
	}
	selector := filepath.Join(root, "current")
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
	entries, err := os.ReadDir(generations)
	if err != nil {
		return State{}, err
	}
	for _, entry := range entries {
		if entry.Name() != name && !strings.HasPrefix(entry.Name(), ".") {
			if err := os.RemoveAll(filepath.Join(generations, entry.Name())); err != nil {
				return State{}, err
			}
		}
	}
	return State{Binding: binding, Generation: generation, Path: TokenPath(home, binding)}, nil
}

func ensureDirectory(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged subject binding directory %s", path)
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

func ensureRoot(root, binding string) error {
	if info, err := os.Lstat(root); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("refusing unmanaged subject binding root %s", root)
		}
		var recorded receipt
		if err := readJSON(filepath.Join(root, receiptName), &recorded); err != nil || recorded.Binding != binding || recorded.Generation != 0 {
			return fmt.Errorf("refusing unmanaged subject binding root %s", root)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, "."+binding+".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := writeJSON(filepath.Join(stage, receiptName), receipt{Binding: binding}); err != nil {
		return err
	}
	if err := os.Rename(stage, root); err != nil {
		if _, statErr := os.Stat(root); statErr == nil {
			return ensureRoot(root, binding)
		}
		return err
	}
	return nil
}

func ensureGeneration(parent, target, binding string, generation int, value string) error {
	if info, err := os.Lstat(target); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("existing subject binding generation %d is not owned", generation)
		}
		var recorded receipt
		if err := readJSON(filepath.Join(target, receiptName), &recorded); err != nil ||
			recorded.Binding != binding || recorded.Generation != generation {
			return fmt.Errorf("existing subject binding generation %d is not owned", generation)
		}
		body, err := os.ReadFile(filepath.Join(target, "token"))
		tokenInfo, statErr := os.Lstat(filepath.Join(target, "token"))
		if err != nil || statErr != nil || !tokenInfo.Mode().IsRegular() ||
			tokenInfo.Mode().Perm() != 0o600 || string(body) != value+"\n" {
			return fmt.Errorf("existing subject binding generation %d differs from authority", generation)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(parent, "."+strconv.Itoa(generation)+".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.WriteFile(filepath.Join(stage, "token"), []byte(value+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(stage, receiptName), receipt{Binding: binding, Generation: generation}); err != nil {
		return err
	}
	if err := os.Rename(stage, target); err != nil {
		if _, statErr := os.Stat(target); statErr == nil {
			return ensureGeneration(parent, target, binding, generation, value)
		}
		return err
	}
	return nil
}

// Remove deletes only a binding root carrying the expected ownership receipt
// and closed layout. An absent root is already removed.
func Remove(home, binding string) error {
	if !known(binding) {
		return errors.New("unsupported subject binding")
	}
	root := Root(home, binding)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := ensureRoot(root, binding); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != receiptName && entry.Name() != "current" && entry.Name() != "generations" {
			return fmt.Errorf("refusing to remove subject binding with unmanaged path %s", entry.Name())
		}
	}
	return os.RemoveAll(root)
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
