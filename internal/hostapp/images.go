package hostapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/distribution/reference"
)

// A revision pins a container image by embedding its exact digest reference,
// as Tet's launcher embeds its app and desktop. The launcher never pulls, so
// a pinned image is required even when no container uses it.
var (
	imagePinRE      = regexp.MustCompile(`[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+@sha256:[0-9a-f]{64}`)
	podmanImageIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const imageReleaseTimeout = 2 * time.Minute

// imagePins reports the digest references a revision's executable embeds. A
// revision without an executable pins nothing; an unreadable one is an error,
// never an empty set.
func imagePins(root, version string) ([]string, error) {
	path := filepath.Join(RevisionDir(root, version), serviceExecutable)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("revision %s executable is not a regular file", version)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var pins []string
	for _, match := range imagePinRE.FindAll(raw, -1) {
		pin := string(match)
		if named, err := reference.ParseNormalizedNamed(pin); err != nil || seen[pin] {
			continue
		} else if _, digested := named.(reference.Canonical); !digested {
			continue
		}
		seen[pin] = true
		pins = append(pins, pin)
	}
	return pins, nil
}

// Podman is the executor user's own rootless engine, reached only through its
// fixed API socket as the host application reaches it, so no connection
// configuration or CONTAINER_HOST can redirect a removal.
type Podman struct {
	Socket string
	Log    *slog.Logger
	Run    func(context.Context, ...string) ([]byte, error)
}

// UserPodman returns the calling user's rootless Podman API. An absent socket
// says nothing about the store behind it, so it is never read as "no images":
// every call then fails and a pin-bearing revision waits for a later pass.
func UserPodman(log *slog.Logger) *Podman {
	return &Podman{Socket: fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid()), Log: log}
}

func (p *Podman) podman(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"--remote", "--url", "unix://" + p.Socket}, args...)
	if p.Run != nil {
		return p.Run(ctx, full...)
	}
	raw, err := exec.CommandContext(ctx, "podman", full...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		detail := strings.TrimSpace(string(exit.Stderr))
		if len(detail) > 512 {
			detail = detail[:512]
		}
		return nil, fmt.Errorf("podman %s: %w: %s", strings.Join(args, " "), err, detail)
	}
	return raw, err
}

// resolve uses Podman's own lookup, the one the launcher uses to find its
// preloaded image, so a pin protects exactly the image its revision would run.
func (p *Podman) resolve(ctx context.Context, pin string) (string, bool, error) {
	if _, err := p.podman(ctx, "image", "exists", pin); err != nil {
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "", false, nil
		}
		return "", false, err
	}
	raw, err := p.podman(ctx, "image", "inspect", "--format", "{{.Id}}", pin)
	if err != nil {
		return "", false, err
	}
	id := strings.TrimSpace(string(raw))
	if !podmanImageIDRE.MatchString(id) {
		return "", false, fmt.Errorf("podman image inspect %s: malformed image identity", pin)
	}
	return id, true, nil
}

// release removes, without force, each image a retiring revision pins that no
// kept pin resolves to. Podman itself refuses any image a container uses,
// running or not, which also keeps that container's UID-mapped layers. An
// image released earlier is absent and simply skipped. While a kept revision
// embeds no pin, its own images, such as an unchanged desktop, are unknown,
// so a present image is never released.
func (p *Podman) release(retiring, kept, unpinned []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), imageReleaseTimeout)
	defer cancel()
	protected := map[string]bool{}
	for _, pin := range kept {
		id, found, err := p.resolve(ctx, pin)
		if err != nil {
			return err
		}
		if found {
			protected[id] = true
		}
	}
	var failures []error
	for _, pin := range retiring {
		id, found, err := p.resolve(ctx, pin)
		if err != nil {
			return err
		}
		if !found || protected[id] {
			continue
		}
		if len(unpinned) > 0 {
			failures = append(failures, fmt.Errorf("kept revision %s embeds no image reference", unpinned[0]))
			continue
		}
		// Removal by ID needs a single name. A tag an older launcher left on
		// this exact image goes first; its digest name stays, so the pin still
		// finds a refused image on the next pass. Untagging never changes what
		// a container references.
		var tags []string
		raw, err := p.podman(ctx, "image", "inspect", "--format", "{{json .RepoTags}}", id)
		if err == nil {
			err = json.Unmarshal(raw, &tags)
		}
		if err == nil && len(tags) > 0 {
			_, err = p.podman(ctx, append([]string{"untag", id}, tags...)...)
		}
		if err == nil {
			_, err = p.podman(ctx, "image", "rm", id)
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if p.Log != nil {
			p.Log.Info("superseded host application image released", "image", pin, "id", id)
		}
	}
	return errors.Join(failures...)
}
