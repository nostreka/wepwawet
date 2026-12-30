package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

type TailnetState struct {
	Installed  bool
	Connected  bool
	ControlURL string
	Hostname   string
}

type TailnetHostLane interface {
	InspectTailnet(context.Context, Resource) (TailnetState, error)
	JoinTailnet(context.Context, Resource, string, string) error
}

type PreauthKeyIssuer interface {
	Issue(context.Context, string) (string, error)
	Forget(context.Context, string) error
}

type MeshBootstrapper interface {
	Ensure(context.Context, Resource) error
	Forget(context.Context, Resource) error
}

type TailnetBootstrap struct {
	Lane       TailnetHostLane
	Issuer     PreauthKeyIssuer
	ControlURL string
}

func (b TailnetBootstrap) Forget(ctx context.Context, resource Resource) error {
	if b.Issuer == nil {
		return errors.New("Tailnet bootstrap is not configured")
	}
	return b.Issuer.Forget(ctx, resource.Name)
}

func (b TailnetBootstrap) Ensure(ctx context.Context, resource Resource) error {
	if b.Lane == nil || b.Issuer == nil || b.ControlURL == "" {
		return errors.New("Tailnet bootstrap is not configured")
	}
	if err := validID(resource.Name); err != nil {
		return fmt.Errorf("invalid Tailnet hostname: %w", err)
	}
	state, err := b.Lane.InspectTailnet(ctx, resource)
	if err != nil {
		return fmt.Errorf("inspect Tailnet membership: %w", err)
	}
	if state.Connected {
		if state.ControlURL != b.ControlURL || state.Hostname != resource.Name {
			return fmt.Errorf("host is connected to Tailnet as %q at %q, want %q at %q",
				state.Hostname, state.ControlURL, resource.Name, b.ControlURL)
		}
		return nil
	}
	key, err := b.Issuer.Issue(ctx, resource.Name)
	if err != nil {
		return fmt.Errorf("issue one-use Tailnet key: %w", err)
	}
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return errors.New("Headscale returned an invalid preauth key")
	}
	if err := b.Lane.JoinTailnet(ctx, resource, b.ControlURL, key); err != nil {
		return fmt.Errorf("join Tailnet: %w", err)
	}
	state, err = b.Lane.InspectTailnet(ctx, resource)
	if err != nil {
		return fmt.Errorf("verify Tailnet membership: %w", err)
	}
	if !state.Connected || state.ControlURL != b.ControlURL || state.Hostname != resource.Name {
		return fmt.Errorf("Tailnet join did not establish %q at %q", resource.Name, b.ControlURL)
	}
	return nil
}

type commandOutput func(context.Context, string, ...string) ([]byte, error)

type HeadscaleCLI struct {
	output commandOutput
}

func NewHeadscaleCLI() *HeadscaleCLI {
	return &HeadscaleCLI{output: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}}
}

var headscaleUserID = regexp.MustCompile(`^[0-9]+$`)

func (h *HeadscaleCLI) Issue(ctx context.Context, _ string) (string, error) {
	if h == nil || h.output == nil {
		return "", errors.New("Headscale CLI is not configured")
	}
	usersJSON, err := h.output(ctx, "docker", "exec", "headscale", "headscale", "users", "list", "-o", "json")
	if err != nil {
		return "", fmt.Errorf("list Headscale users: %w", err)
	}
	var users []struct {
		ID   json.RawMessage `json:"id"`
		Name string          `json:"name"`
	}
	if err := json.Unmarshal(usersJSON, &users); err != nil {
		return "", errors.New("parse Headscale users response")
	}
	var userID string
	for _, user := range users {
		if user.Name != "infra" {
			continue
		}
		if userID != "" {
			return "", errors.New("Headscale has more than one infra user")
		}
		userID = strings.Trim(string(user.ID), `"`)
	}
	if !headscaleUserID.MatchString(userID) {
		return "", errors.New("Headscale infra user is missing or has an invalid ID")
	}
	keyJSON, err := h.output(ctx, "docker", "exec", "headscale", "headscale", "preauthkeys", "create",
		"-u", userID, "-e", "30m", "--tags", "tag:infra", "-o", "json")
	if err != nil {
		return "", errors.New("create Headscale preauth key")
	}
	var issued struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(keyJSON, &issued); err != nil || issued.Key == "" || strings.ContainsAny(issued.Key, "\r\n") {
		return "", errors.New("parse Headscale preauth key response")
	}
	return issued.Key, nil
}

// Forget removes one node with the exact logical hostname before a replacement
// joins. The caller has already stopped and re-read the provider-owned guest,
// so Headscale's connection bit may be stale. Missing is already forgotten and
// duplicates are refused rather than guessed through.
func (h *HeadscaleCLI) Forget(ctx context.Context, name string) error {
	if h == nil || h.output == nil {
		return errors.New("Headscale CLI is not configured")
	}
	raw, err := h.output(ctx, "docker", "exec", "headscale", "headscale", "nodes", "list", "-o", "json")
	if err != nil {
		return fmt.Errorf("list Headscale nodes: %w", err)
	}
	var nodes []struct {
		ID        json.RawMessage `json:"id"`
		GivenName string          `json:"given_name"`
	}
	if err := json.Unmarshal(raw, &nodes); err != nil {
		return errors.New("parse Headscale nodes response")
	}
	var id string
	for _, node := range nodes {
		if node.GivenName != name {
			continue
		}
		if id != "" {
			return fmt.Errorf("Headscale has more than one node named %s", name)
		}
		id = strings.Trim(string(node.ID), `"`)
	}
	if id == "" {
		return nil
	}
	if !headscaleUserID.MatchString(id) {
		return errors.New("Headscale node has an invalid ID")
	}
	if _, err := h.output(ctx, "docker", "exec", "headscale", "headscale", "nodes", "delete",
		"-i", id, "--force"); err != nil {
		return fmt.Errorf("delete Headscale node %s: %w", name, err)
	}
	return nil
}
