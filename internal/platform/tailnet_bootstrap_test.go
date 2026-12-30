package platform

import (
	"context"
	"reflect"
	"testing"
)

type fakeTailnetHostLane struct {
	state TailnetState
	joins int
}

func (f *fakeTailnetHostLane) InspectTailnet(context.Context, Resource) (TailnetState, error) {
	return f.state, nil
}

func (f *fakeTailnetHostLane) JoinTailnet(_ context.Context, resource Resource, controlURL, _ string) error {
	f.joins++
	f.state = TailnetState{
		Installed: true, Connected: true,
		ControlURL: controlURL, Hostname: resource.Name,
	}
	return nil
}

type fakePreauthKeyIssuer struct {
	issues int
}

func (f *fakePreauthKeyIssuer) Issue(context.Context, string) (string, error) {
	f.issues++
	return "tskey-auth-one-use", nil
}

func (*fakePreauthKeyIssuer) Forget(context.Context, string) error { return nil }

// Catches: retrying a provider-host apply after a successful Tailnet join
// mints another one-use preauth key or runs the join a second time.
func TestTailnetBootstrapRetryIsNoOpAfterExactJoin(t *testing.T) {
	lane := &fakeTailnetHostLane{}
	issuer := &fakePreauthKeyIssuer{}
	bootstrap := TailnetBootstrap{
		Lane: lane, Issuer: issuer, ControlURL: "https://mesh.example.com",
	}
	resource := Resource{Name: "birch"}

	if err := bootstrap.Ensure(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Ensure(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	if issuer.issues != 1 || lane.joins != 1 {
		t.Fatalf("preauth issues=%d joins=%d, want one each", issuer.issues, lane.joins)
	}
}

// Catches: the bootstrap issuing a reusable or untagged key, or issuing it for
// a Headscale user other than the exact infra account.
func TestHeadscaleCLIIssuesOneUseInfraKey(t *testing.T) {
	var commands [][]string
	issuer := &HeadscaleCLI{output: func(_ context.Context, name string, args ...string) ([]byte, error) {
		command := append([]string{name}, args...)
		commands = append(commands, command)
		if len(commands) == 1 {
			return []byte(`[{"id":7,"name":"infra"},{"id":8,"name":"other"}]`), nil
		}
		return []byte(`{"key":"tskey-auth-one-use"}`), nil
	}}

	key, err := issuer.Issue(context.Background(), "birch")
	if err != nil {
		t.Fatal(err)
	}
	if key != "tskey-auth-one-use" {
		t.Fatalf("issued key = %q", key)
	}
	want := []string{"docker", "exec", "headscale", "headscale", "preauthkeys", "create",
		"-u", "7", "-e", "30m", "--tags", "tag:infra", "-o", "json"}
	if len(commands) != 2 || !reflect.DeepEqual(commands[1], want) {
		t.Fatalf("preauth command = %v, want %v", commands, want)
	}
}

// Catches: a stopped replacement guest remaining blocked forever on
// Headscale's stale online bit and leaving a duplicate registration.
func TestHeadscaleCLIForgetsOneExactNodeWithStaleOnlineBit(t *testing.T) {
	var commands [][]string
	issuer := &HeadscaleCLI{output: func(_ context.Context, name string, args ...string) ([]byte, error) {
		command := append([]string{name}, args...)
		commands = append(commands, command)
		if len(commands) == 1 {
			return []byte(`[{"id":27,"given_name":"birch","online":true}]`), nil
		}
		return []byte("Node deleted"), nil
	}}
	if err := issuer.Forget(context.Background(), "birch"); err != nil {
		t.Fatal(err)
	}
	want := []string{"docker", "exec", "headscale", "headscale", "nodes", "delete",
		"-i", "27", "--force"}
	if len(commands) != 2 || !reflect.DeepEqual(commands[1], want) {
		t.Fatalf("Headscale delete command = %v, want %v", commands, want)
	}
}
