// Package infra describes the value-free projection shared with nosop.
// The catalog is for display and validation. It contains no executable commands.
package infra

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	EnvController      = "WEPWAWET_INFRA_CONTROLLER"
	EnvOperator        = "WEPWAWET_INFRA_OPERATOR"
	EnvControlTarget   = "WEPWAWET_INFRA_CONTROL_TARGET"
	EnvEventBoundaries = "WEPWAWET_INFRA_EVENT_BOUNDARIES"
	EnvSourceURL       = "WEPWAWET_INFRA_SOURCE_URL"
)

// Controller returns the configured infrastructure controller target ID, or ""
// when infrastructure operations are not configured.
func Controller() string {
	return strings.TrimSpace(os.Getenv(EnvController))
}

// Operator returns the configured infrastructure operator executor ID, or "".
func Operator() string {
	return strings.TrimSpace(os.Getenv(EnvOperator))
}

// SourceURL returns the web address of file at revision in the infrastructure
// repository, or "" when no source address is configured.
func SourceURL(revision, file string) string {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv(EnvSourceURL)), "/")
	if base == "" {
		return ""
	}
	return base + "/" + revision + "/" + file
}

// ControlTarget returns the target ID recorded for local control-plane
// infrastructure receipts.
func ControlTarget() string {
	if target := strings.TrimSpace(os.Getenv(EnvControlTarget)); target != "" {
		return target
	}
	return "control-plane"
}

// ControllerBoundary returns "<controller>/<operator>", or "" when either is unset.
func ControllerBoundary() string {
	c, o := Controller(), Operator()
	if c == "" || o == "" {
		return ""
	}
	return c + "/" + o
}

// EventBoundaries returns the configured "<target>/<executor>" boundaries
// whose completed nosop runs are forwarded.
func EventBoundaries() []string {
	var out []string
	if b := ControllerBoundary(); b != "" {
		out = append(out, b)
	}
	for _, entry := range strings.Split(os.Getenv(EnvEventBoundaries), ",") {
		if entry = strings.TrimSpace(entry); entry != "" && !slices.Contains(out, entry) {
			out = append(out, entry)
		}
	}
	return out
}

var (
	ErrInvalid = errors.New("invalid infrastructure record")
	revision   = regexp.MustCompile("^[0-9a-f]{40}$")
	identifier = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
	playbook   = regexp.MustCompile("^ansible/playbooks/(bootstrap|platform|runtime)/[A-Za-z0-9_-]+[.]ya?ml$")
	source     = regexp.MustCompile("^[a-zA-Z0-9_./@+-]+$")
)

type Catalog struct {
	Revision   string      `json:"revision"`
	Hosts      []string    `json:"hosts"`
	Operations []Operation `json:"operations"`
	// Procedures are done by hand or in a shell. They are only for reading, so
	// Lookup and Allows never see them.
	Procedures  []Operation  `json:"procedures,omitempty"`
	Playbooks   []string     `json:"playbooks"`
	Automations []Automation `json:"automations"`
}

type Operation struct {
	Name     string   `json:"name"`
	Summary  string   `json:"summary"`
	Target   string   `json:"target"`
	Hosts    []string `json:"hosts,omitempty"` // every machine of Target, when it names machines
	Risk     string   `json:"risk"`
	Status   string   `json:"status"`
	Executor string   `json:"executor"`
	Runbook  string   `json:"runbook,omitempty"`
	Sources  []string `json:"sources"`
	Steps    []Step   `json:"steps"`
}

type Step struct {
	Mode    string  `json:"mode"`
	Inputs  []Input `json:"inputs"`
	Blocked string  `json:"blocked,omitempty"`
	Reason  string  `json:"reason,omitempty"` // stable code for Blocked
}

type Input struct {
	Name    string   `json:"name"`
	Prompt  string   `json:"prompt"`
	Host    bool     `json:"host"`
	Pattern string   `json:"pattern,omitempty"`
	Hosts   []string `json:"hosts,omitempty"` // what Pattern allows for a host input
}

type Automation struct {
	Playbook string `json:"playbook"`
	Name     string `json:"name"`
	Trigger  string `json:"trigger"`
	Target   string `json:"target"`
	Effect   string `json:"effect"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	Tag      string `json:"tag,omitempty"`
}

type Request struct {
	ID         string            `json:"id"`
	Revision   string            `json:"revision"`
	Name       string            `json:"name"`
	Mode       string            `json:"mode"`
	Confirm    string            `json:"confirm"`
	Parameters map[string]string `json:"parameters"`
	Expires    string            `json:"expires,omitempty"`
}

// ReasonAccessRevoked rejects a check whose requester lost its grant before an
// executor took it.
const ReasonAccessRevoked = "access_revoked"

type Result struct {
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Changed *int   `json:"changed,omitempty"`
	Added   *int   `json:"added,omitempty"`
	Removed *int   `json:"removed,omitempty"`
}

type Event struct {
	ID       string   `json:"id"`
	Revision string   `json:"revision"`
	Name     string   `json:"name"`
	Playbook string   `json:"playbook"`
	Mode     string   `json:"mode"`
	Origin   string   `json:"origin"`
	Started  string   `json:"started"`
	Finished string   `json:"finished"`
	Status   string   `json:"status"`
	Hosts    []string `json:"hosts"`
	Changed  *int     `json:"changed,omitempty"`
	Added    *int     `json:"added,omitempty"`
	Removed  *int     `json:"removed,omitempty"`
}

func validID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

func validSource(s string) bool {
	return len(s) <= 512 && fs.ValidPath(s) && s != "." && source.MatchString(s)
}

// ValidName reports whether s can name a catalog operation.
func ValidName(s string) bool { return identifier.MatchString(s) }

func validHosts(hosts []string) bool {
	return !slices.ContainsFunc(hosts, func(h string) bool { return !identifier.MatchString(h) })
}

func (c Catalog) Validate() error {
	if !revision.MatchString(c.Revision) || len(c.Operations) == 0 || len(c.Playbooks) == 0 {
		return ErrInvalid
	}
	if !validHosts(c.Hosts) {
		return ErrInvalid
	}
	books := map[string]bool{}
	for _, p := range c.Playbooks {
		if !playbook.MatchString(p) || books[p] {
			return ErrInvalid
		}
		books[p] = true
	}
	for _, a := range c.Automations {
		if !books[a.Playbook] || !validSource(a.Source) || a.Kind != "ansible" && a.Kind != "service" || a.Name == "" || a.Trigger == "" || a.Effect == "" || a.Target == "" {
			return ErrInvalid
		}
	}
	names := map[string]bool{}
	for i, o := range slices.Concat(c.Operations, c.Procedures) {
		procedure := i >= len(c.Operations)
		if names[o.Name] || !identifier.MatchString(o.Name) || o.Summary == "" || o.Target == "" ||
			o.Runbook != "" && !validSource(o.Runbook) ||
			!slices.Contains([]string{"ansible", "terraform", "shell"}, o.Executor) && !(procedure && o.Executor == "manual") ||
			!validHosts(o.Hosts) ||
			o.Status != "approved" && o.Status != "check-only" ||
			!slices.Contains([]string{"low", "medium", "high", "critical"}, o.Risk) {
			return ErrInvalid
		}
		names[o.Name] = true
		for _, s := range o.Sources {
			if !validSource(s) {
				return ErrInvalid
			}
		}
		modes := map[string]bool{}
		for _, step := range o.Steps {
			if !mode(step.Mode) || modes[step.Mode] || step.Mode == "apply" && o.Status != "approved" ||
				procedure && step.Blocked == "" || step.Reason != "" && (step.Blocked == "" || !identifier.MatchString(step.Reason)) {
				return ErrInvalid
			}
			modes[step.Mode] = true
			seen := map[string]bool{}
			for _, in := range step.Inputs {
				if !identifier.MatchString(in.Name) || seen[in.Name] || len(in.Pattern) > 1024 || !validHosts(in.Hosts) {
					return ErrInvalid
				}
				seen[in.Name] = true
			}
		}
	}
	return nil
}

func mode(s string) bool { return s == "check" || s == "apply" || s == "verify" }

func (c Catalog) Lookup(name string) (Operation, bool) {
	for _, o := range c.Operations {
		if o.Name == name {
			return o, true
		}
	}
	return Operation{}, false
}

// Only non-secret, structured inputs can ever be persisted in an owner review.
func (r Request) Validate() error {
	if !validID(r.ID) || !revision.MatchString(r.Revision) || !identifier.MatchString(r.Name) || r.Confirm != r.Name || !mode(r.Mode) {
		return ErrInvalid
	}
	if _, err := time.Parse(time.RFC3339, r.Expires); err != nil {
		return ErrInvalid
	}
	for k, v := range r.Parameters {
		switch k {
		case "NOSOP_LIMIT", "NOSOP_HOST", "NOSOP_SOURCE_HOST", "NOSOP_TARGET_HOST", "NOSOP_CA_ENROLLED_HOST", "NOSOP_LINUX_HOST", "NOSOP_TARGET", "NOSOP_TARGET_ID", "NOSOP_REMOTE_USER":
			if !identifier.MatchString(v) {
				return ErrInvalid
			}
		case "NOSOP_PACKAGES":
			if len(v) > 4096 || !packages.MatchString(v) {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}

var packages = regexp.MustCompile("^[a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+( [a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+)*$")

func (i Input) Accepts(value string) bool {
	if i.Pattern == "" {
		return true
	}
	ok, err := regexp.MatchString("^(?:"+i.Pattern+")$", value)
	return err == nil && ok
}

// HostParameter reports whether a request parameter names a machine.
func HostParameter(name string) bool {
	return name != "NOSOP_PACKAGES" && name != "NOSOP_REMOTE_USER"
}

func (c Catalog) Allows(r Request) bool {
	if c.Revision != r.Revision || r.Validate() != nil {
		return false
	}
	o, ok := c.Lookup(r.Name)
	if !ok || o.Executor != "ansible" && o.Executor != "terraform" || r.Mode == "apply" && o.Status != "approved" {
		return false
	}
	for _, step := range o.Steps {
		if step.Mode != r.Mode || step.Blocked != "" || len(step.Inputs) != len(r.Parameters) {
			continue
		}
		for _, i := range step.Inputs {
			v := r.Parameters[i.Name]
			if v == "" || !i.Accepts(v) {
				return false
			}
			if i.Host || HostParameter(i.Name) {
				if !slices.Contains(c.Hosts, v) {
					return false
				}
			}
		}
		return true
	}
	return false
}

func (r Result) Validate() error {
	if r.Status != "succeeded" && r.Status != "rejected" && r.Status != "failed" {
		return ErrInvalid
	}
	if r.Status == "succeeded" && r.Reason != "" || !slices.Contains([]string{"", "revision_changed", "invalid_input", "unavailable", "execution_failed", ReasonAccessRevoked}, r.Reason) {
		return ErrInvalid
	}
	return counts(r.Changed, r.Added, r.Removed)
}

func counts(ns ...*int) error {
	for _, n := range ns {
		if n != nil && (*n < 0 || *n > 1000000000) {
			return ErrInvalid
		}
	}
	return nil
}

func (e Event) Validate() error {
	if !validID(e.ID) || e.Revision != "" && !revision.MatchString(e.Revision) || len(e.Hosts) > 256 || !slices.Contains([]string{"succeeded", "failed", "unknown"}, e.Status) {
		return ErrInvalid
	}
	if e.Origin == "nosop" {
		if !identifier.MatchString(e.Name) || e.Playbook != "" || !mode(e.Mode) || e.Revision == "" {
			return ErrInvalid
		}
	} else if !slices.Contains([]string{"ansible", "timer", "ci"}, e.Origin) || e.Name != "" || !playbook.MatchString(e.Playbook) || !slices.Contains([]string{"inspect", "check", "apply"}, e.Mode) {
		return ErrInvalid
	}
	for _, h := range e.Hosts {
		if !identifier.MatchString(h) {
			return ErrInvalid
		}
	}
	start, err := time.Parse(time.RFC3339, e.Started)
	end, endErr := time.Parse(time.RFC3339, e.Finished)
	if err != nil || endErr != nil || !strings.HasSuffix(e.Started, "Z") && !strings.HasSuffix(e.Started, "+00:00") || end.Before(start) {
		return ErrInvalid
	}
	return counts(e.Changed, e.Added, e.Removed)
}
