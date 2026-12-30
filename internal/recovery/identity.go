package recovery

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// Identity is the offline age identity whose private half exists only on
// the printed sheet and, during a ceremony, in this workspace.
type Identity struct {
	*age.X25519Identity
}

// Recipient is the public recipient every envelope is sealed to.
func (i Identity) Recipient() string { return i.X25519Identity.Recipient().String() }

// GenerateIdentity creates a new offline identity for a new recovery
// generation and keeps it in the workspace. It refuses to replace one that is
// already loaded: an identity that sealed envelopes must not silently change
// under them.
func (w *Workspace) GenerateIdentity() (Identity, error) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return Identity{}, err
	}
	if err := w.storeIdentity(identity); err != nil {
		return Identity{}, err
	}
	return Identity{identity}, nil
}

// EnterIdentity reads the identity printed on the current sheet, one line,
// from the given reader (a terminal with echo off, never an argument).
func (w *Workspace) EnterIdentity(r io.Reader) (Identity, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Identity{}, err
	}
	identity, err := age.ParseX25519Identity(strings.TrimSpace(line))
	if err != nil {
		return Identity{}, errors.New("the entered value is not an age identity")
	}
	if err := w.storeIdentity(identity); err != nil {
		return Identity{}, err
	}
	return Identity{identity}, nil
}

func (w *Workspace) storeIdentity(identity *age.X25519Identity) error {
	dir, err := w.ensureDir(dirIdentity)
	if err != nil {
		return err
	}
	path := w.path(dirIdentity, fileIdentity)
	if _, err := os.Lstat(path); err == nil {
		return errors.New("an identity is already loaded; discard the session to change it")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	_ = dir
	_, err = fmt.Fprintln(file, identity.String())
	return err
}

// LoadIdentity returns the identity of this session or an error naming what
// to do when none is loaded.
func (w *Workspace) LoadIdentity() (Identity, error) {
	path := w.path(dirIdentity, fileIdentity)
	if err := requirePrivateFile(path); err != nil {
		if os.IsNotExist(err) {
			return Identity{}, errors.New("no recovery identity is loaded: run `wepwawet recovery identity generate` for a new generation or `identity enter` from the current sheet")
		}
		return Identity{}, fmt.Errorf("identity file: %w", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Identity{}, err
	}
	identity, err := age.ParseX25519Identity(strings.TrimSpace(string(body)))
	if err != nil {
		return Identity{}, errors.New("the loaded identity file is not an age identity")
	}
	return Identity{identity}, nil
}
