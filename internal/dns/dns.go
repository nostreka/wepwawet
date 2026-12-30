// Package dns compiles deployment-owned Cloudflare route records for the
// dedicated Terraform root. It never emits node, MX or bootstrap names.
package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// ErrRateLimited reports that the DNS provider asked Terraform to slow down.
var ErrRateLimited = errors.New("deployment DNS provider rate limited")

const applyFailureCooldown = 6 * time.Minute

// Record is one deployment-owned private A record or public A/AAAA pair.
type Record struct {
	Host     string `json:"host"`
	Exposure string `json:"exposure"`
	Answer   string `json:"answer,omitempty"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
}

// Applier writes the desired records through the dedicated Terraform root.
type Applier interface {
	Validate(recs []Record) error
	Apply(ctx context.Context, records func() ([]Record, error)) error
}

// Input is the Terraform variable file Wepwawet generates. The root consumes
// this file and does not take Terraform source from deployments.
type Input struct {
	Routes map[string]struct {
		Answer string `json:"answer"`
	} `json:"routes"`
	PublicRoutes map[string]struct {
		Zone string `json:"zone"`
		IPv4 string `json:"ipv4"`
		IPv6 string `json:"ipv6"`
	} `json:"public_routes"`
}

// Check rejects invalid records before they become Terraform input.
func Check(rec Record) error {
	switch rec.Exposure {
	case "", "private":
		if err := contract.ValidPrivateRouteHost(rec.Host); err != nil {
			return err
		}
		if strings.TrimSpace(rec.Answer) == "" {
			return fmt.Errorf("route %s has no private address", rec.Host)
		}
	case "public":
		if ip := net.ParseIP(strings.TrimSpace(rec.IPv4)); ip == nil || ip.To4() == nil {
			return fmt.Errorf("route %s has no valid public IPv4", rec.Host)
		}
		if ip := net.ParseIP(strings.TrimSpace(rec.IPv6)); ip == nil || ip.To4() != nil {
			return fmt.Errorf("route %s has no valid public IPv6", rec.Host)
		}
	default:
		return fmt.Errorf("route %s has invalid exposure %q", rec.Host, rec.Exposure)
	}
	return nil
}

// Validate rejects records that cannot be represented by the configured root.
func Validate(recs []Record, publicZones []string) error {
	for _, rec := range recs {
		if err := Check(rec); err != nil {
			return err
		}
		if rec.Exposure == contract.ExposurePublic {
			if _, err := publicZone(rec.Host, publicZones); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteInput writes the generated Terraform variable file.
func WriteInput(path string, recs []Record, publicZones []string) error {
	if err := Validate(recs, publicZones); err != nil {
		return err
	}
	input := Input{Routes: map[string]struct {
		Answer string `json:"answer"`
	}{}, PublicRoutes: map[string]struct {
		Zone string `json:"zone"`
		IPv4 string `json:"ipv4"`
		IPv6 string `json:"ipv6"`
	}{}}
	for _, rec := range recs {
		if rec.Exposure == "public" {
			zone, err := publicZone(rec.Host, publicZones)
			if err != nil {
				return err
			}
			input.PublicRoutes[rec.Host] = struct {
				Zone string `json:"zone"`
				IPv4 string `json:"ipv4"`
				IPv6 string `json:"ipv6"`
			}{Zone: zone, IPv4: rec.IPv4, IPv6: rec.IPv6}
		} else {
			input.Routes[rec.Host] = struct {
				Answer string `json:"answer"`
			}{Answer: rec.Answer}
		}
	}
	raw, err := json.MarshalIndent(input, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

func publicZone(host string, zones []string) (string, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	var matched string
	for _, zone := range zones {
		zone = strings.TrimSpace(strings.ToLower(zone))
		if (host == zone || strings.HasSuffix(host, "."+zone)) && len(zone) > len(matched) {
			matched = zone
		}
	}
	if matched == "" {
		return "", fmt.Errorf("public route %s is outside the configured zones", host)
	}
	return matched, nil
}

// External leaves the records to the operator: it checks them and logs which
// names have to resolve where, without calling a provider.
type External struct {
	Log *slog.Logger
}

// Validate checks generated records before the control plane claims their
// durable ownership.
func (e External) Validate(recs []Record) error {
	for _, rec := range recs {
		if err := Check(rec); err != nil {
			return err
		}
	}
	return nil
}

// Apply logs the complete desired record set.
func (e External) Apply(_ context.Context, records func() ([]Record, error)) error {
	recs, err := records()
	if err != nil {
		return err
	}
	want := make([]string, 0, len(recs))
	for _, rec := range recs {
		answer := rec.Answer
		if rec.Exposure == contract.ExposurePublic {
			answer = rec.IPv4 + "," + rec.IPv6
		}
		want = append(want, rec.Host+"="+answer)
	}
	e.Log.Info("deployment DNS is managed externally", "records", want)
	return nil
}

// Terraform applies generated inputs with the versioned root and its own state.
type Terraform struct {
	mu      sync.Mutex
	retryAt time.Time
	// applied is the input of the last successful apply. It lives only in
	// memory, so a restart, and with it every release of the root, applies once.
	applied     []byte
	Dir         string
	VarFile     string
	Backend     string
	Terraform   string
	PublicZones []string
}

// Validate checks generated records before the control plane claims their
// durable ownership.
func (t *Terraform) Validate(recs []Record) error {
	return Validate(recs, t.PublicZones)
}

// Apply reads current ownership inside the same serial boundary that writes
// the input and applies it. A queued finalization must not apply an old snapshot.
func (t *Terraform) Apply(ctx context.Context, records func() ([]Record, error)) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if time.Now().Before(t.retryAt) {
		return fmt.Errorf("%w: previous DNS apply is cooling down", ErrRateLimited)
	}
	if t.Dir == "" {
		return fmt.Errorf("deployment DNS terraform directory is not configured")
	}
	varFile := t.VarFile
	if varFile == "" {
		varFile = filepath.Join(t.Dir, "routes.auto.tfvars.json")
	}
	recs, err := records()
	if err != nil {
		return err
	}
	if err := WriteInput(varFile, recs, t.PublicZones); err != nil {
		return err
	}
	input, err := os.ReadFile(varFile)
	if err != nil {
		return err
	}
	// Most activations keep their hostnames. Terraform would still read every
	// record from the provider before finding nothing to change.
	if t.applied != nil && bytes.Equal(input, t.applied) {
		return nil
	}
	t.applied = nil
	bin := t.Terraform
	if bin == "" {
		bin = "terraform"
	}
	initArgs := []string{"-chdir=" + t.Dir, "init", "-input=false", "-no-color"}
	if t.Backend != "" {
		initArgs = append(initArgs, "-backend-config="+t.Backend)
	}
	if err := runTerraform(ctx, bin, initArgs...); err != nil {
		t.retryAt = time.Now().Add(applyFailureCooldown)
		return err
	}
	applyArgs := []string{"-chdir=" + t.Dir, "apply", "-input=false", "-no-color", "-auto-approve", "-parallelism=1"}
	err = runTerraform(ctx, bin, applyArgs...)
	if err != nil {
		t.retryAt = time.Now().Add(applyFailureCooldown)
		return err
	}
	t.retryAt = time.Time{}
	t.applied = input
	return nil
}

func runTerraform(ctx context.Context, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		terraformErr := fmt.Errorf("terraform %s: %s", args[0], diagnosticLine(msg))
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: %v", ctxErr, terraformErr)
		}
		lower := strings.Join(strings.Fields(strings.ToLower(string(out))), " ")
		has429 := strings.Contains(lower, "429")
		has971 := strings.Contains(lower, "971")
		hasRateReason := strings.Contains(lower, "too many requests") || strings.Contains(lower, "throttl")
		if (has429 && (has971 || hasRateReason)) || (has971 && hasRateReason) ||
			strings.Contains(lower, "consider throttling your request speed") {
			return fmt.Errorf("%w: %v", ErrRateLimited, terraformErr)
		}
		return terraformErr
	}
	return nil
}

func diagnosticLine(s string) string {
	var summary, detail string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Error:") {
			summary = line
			continue
		}
		if summary == "" || line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "cloudflare") || strings.Contains(lower, "request") ||
			strings.Contains(lower, "status") || strings.Contains(lower, "timeout") ||
			strings.Contains(lower, "429") || strings.Contains(lower, "971") ||
			strings.Contains(lower, "throttl") || strings.Contains(lower, "too many") {
			detail = line
		}
	}
	if summary != "" && detail != "" {
		return summary + ": " + detail
	}
	if summary != "" {
		return summary
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
