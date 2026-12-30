// Package cockpit renders the private owner surface from the same value-free
// facts as the operator CLI. Its handler is mounted behind owner authentication.
package cockpit

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/operatoraction"
	"github.com/nostreka/wepwawet/internal/ownerauth"
	"github.com/nostreka/wepwawet/internal/store"
)

//go:embed templates/*.html static
var assets embed.FS

type Server struct {
	db        *store.Store
	actions   *operatoraction.Service
	log       *slog.Logger
	templates *template.Template
}

type fact struct{ Name, Value string }
type layer struct{ Name, Headline, Detail, URL string }
type row struct{ Kind, Name, Context, URL, State, Detail string }
type problem struct {
	store.OperatorProblem
	URL    string
	Folded bool
}
type operation struct {
	store.OperatorOperation
	URL, SubjectURL, Subject string
}
type submissionRow struct{ ID, Subject, Kind, Status, Failure, UpdatedAt, URL string }

type page struct {
	Infra                                                                   *infraPage
	ActionRequest                                                           *operatoraction.Request
	Submissions                                                             []submissionRow
	Screen, Title, Subtitle, CSRF, Alert, Query, Kind, Deployment, Resource string
	Review                                                                  *operatoraction.Review
	Submission                                                              *operatoraction.Submission
	Readbacks                                                               []readback
	Updated                                                                 string
	Refresh                                                                 bool
	Rows                                                                    []row
	Problems                                                                []problem
	Ongoing                                                                 []problem
	Operations                                                              []operation
	Layers                                                                  []layer
	Desired, Live, Observed                                                 []fact
	Reading, Freeze, CLI                                                    string
	View                                                                    *store.OperationView
	Points                                                                  []store.BackupPoint
	Backups                                                                 []store.BackupDeclaration
	Units                                                                   []string
	Sources                                                                 []string
	Target                                                                  string
	NextURL, PreviousURL                                                    string
	ActionURL, ActionLabel, ActionDisabled                                  string
}

func New(database *store.Store, log *slog.Logger) *Server {
	funcs := template.FuncMap{
		"asset": func(name string) string { return assetRoot + name },
		"short": short, "badge": badge, "facts": facts, "stamp": stamp,
		"infraFile": infra.SourceURL, "infraCommand": infraCommand, "infraCounts": infraCounts,
		"intro": func(s string) string {
			first, _, _ := strings.Cut(s, ". ")
			return strings.TrimSuffix(first, ".") + "."
		},
		"subjectURL": subjectURL, "operationURL": operationURL,
		"replace": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	}
	return &Server{db: database, log: log, templates: template.Must(template.New("cockpit").Funcs(funcs).ParseFS(assets, "templates/*.html"))}
}

func (s *Server) WithActions(actions *operatoraction.Service) *Server { s.actions = actions; return s }

// assetRoot changes with the embedded files, so a browser keeps every asset
// until a release replaces it. Relative imports between stylesheets stay
// below the same root.
var assetRoot = "/assets/" + staticDigest() + "/"

func staticDigest() string {
	sum := sha256.New()
	err := fs.WalkDir(assets, "static", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, err := assets.ReadFile(path)
		fmt.Fprintf(sum, "%s %d\n", path, len(body))
		sum.Write(body)
		return err
	})
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// Stylesheets are the cockpit's own layers, in order, for the sign-in pages.
func Stylesheets() []string {
	return []string{assetRoot + "brand/design-system/styles.css", assetRoot + "cockpit.css"}
}

// StaticHandler serves the current assets for good and any other address,
// such as one a page from another release still holds, without caching.
func StaticHandler() http.Handler {
	files, _ := fs.Sub(assets, "static")
	server := http.FileServer(http.FS(files))
	current := http.StripPrefix(assetRoot, server)
	other := http.StripPrefix("/assets/", server)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, assetRoot) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			current.ServeHTTP(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
}

// BrowserHeaders covers auth pages, cockpit responses and errors consistently.
// Repository and machine APIs are mounted outside this browser-only boundary.
func BrowserHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.attention)
	mux.HandleFunc("GET /fleet", s.fleet)
	mux.HandleFunc("GET /subjects", s.subject)
	mux.HandleFunc("GET /operations", s.operations)
	mux.HandleFunc("GET /operations/{id}", s.operation)
	mux.HandleFunc("GET /operations/infra", s.infrastructure)
	mux.HandleFunc("POST /operations/infra/review", s.reviewInfra)
	mux.HandleFunc("GET /operations/infra/reviews/{id}", s.showInfraReview)
	mux.HandleFunc("POST /operations/infra/reviews/{id}/execute", s.executeInfra)
	mux.HandleFunc("POST /actions/review", s.createReview)
	mux.HandleFunc("GET /actions/reviews/{id}", s.showReview)
	mux.HandleFunc("POST /actions/reviews/{id}/execute", s.execute)
	mux.HandleFunc("GET /actions/submissions/{id}", s.submission)
	return mux
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, p page) {
	for i := range p.Operations {
		view, err := s.db.OperationViewByID(p.Operations[i].ID)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		p.Operations[i].Status = view.Status
	}
	p.Updated = time.Now().UTC().Format(time.RFC3339)
	p.CSRF = ownerauth.CSRFToken(r)
	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, "page", p); err != nil {
		s.log.Error("cockpit render failed", "error", err)
		http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

func (s *Server) failure(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "This subject no longer exists or has not been recorded.", http.StatusNotFound)
		return
	}
	s.log.Error("cockpit read failed", "error", err)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Readback is unavailable. Retry or continue with the operator CLI.", http.StatusServiceUnavailable)
}

func (s *Server) readProblems(deployment string) ([]problem, error) {
	list, err := s.db.OperatorProblems(deployment)
	if err != nil {
		return nil, err
	}
	var out []problem
	for _, p := range list {
		item := problem{OperatorProblem: p}
		switch {
		case p.Resource == "platform" || strings.HasPrefix(p.Resource, "platform/"):
			item.URL = subjectURL("platform", "", "", "")
		case strings.HasPrefix(p.Resource, "executor/"):
			item.URL = subjectURL("executor", "", p.Executor, p.Target)
		case strings.HasPrefix(p.Resource, "target/"):
			item.URL = subjectURL("target", "", p.Target, "")
		case p.Deployment != "":
			item.URL = subjectURL("resource", p.Deployment, p.Resource, "")
		default:
			item.URL = "/fleet"
		}
		// A busy lane can belong to a different unit: fold only work whose
		// actual subject matches the diagnostic, never just a shared target.
		if p.OperationID != "" && (p.Code == "unit_not_live" || p.Code == "unit_revision_drift") {
			v, e := s.db.OperationViewByID(p.OperationID)
			if e != nil && !errors.Is(e, store.ErrNotFound) {
				return nil, e
			}
			if e == nil && v.Status == store.OperationPending {
				for _, stage := range v.Stages {
					if stage.Subject == p.Deployment+"/"+strings.TrimPrefix(p.Resource, "unit/") {
						item.Folded = true
					}
				}
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Server) attention(w http.ResponseWriter, r *http.Request) {
	p := page{Screen: "attention", Title: "Attention", Subtitle: "What needs you across the fleet.", Refresh: true}
	problems, err := s.readProblems("")
	if err != nil {
		s.failure(w, r, err)
		return
	}
	for _, v := range problems {
		if v.Folded {
			p.Ongoing = append(p.Ongoing, v)
		} else {
			p.Problems = append(p.Problems, v)
		}
	}
	// Read both active record states independently so old queued work cannot
	// disappear behind a page of terminal history.
	for _, state := range []string{store.StatusRunning, store.StatusQueued} {
		list, err := s.db.OperatorOperations(store.OperatorOperationFilter{Status: state, Limit: 100})
		if err != nil {
			s.failure(w, r, err)
			return
		}
		p.Operations = append(p.Operations, operationRows(list)...)
	}
	s.render(w, r, p)
}

func (s *Server) fleet(w http.ResponseWriter, r *http.Request) {
	p := page{Screen: "fleet", Title: "Fleet", Subtitle: "Deployments, installations and execution boundaries.", Query: r.URL.Query().Get("q")}
	states, err := s.db.Status("")
	if err != nil {
		s.failure(w, r, err)
		return
	}
	for _, d := range states {
		p.Rows = append(p.Rows, row{"deployment", d.Deployment, d.ProjectPath, subjectURL("deployment", d.Deployment, "", ""), "accepted", short(d.DesiredSHA.String)})
		for _, u := range d.Units {
			state := u.State
			detail := u.Target
			if u.Freeze != nil {
				state = "frozen"
				detail += " · " + short(u.Freeze.Revision)
			}
			p.Rows = append(p.Rows, row{"unit", u.Name, d.Deployment, subjectURL("resource", d.Deployment, "unit/"+u.Name, ""), state, detail})
		}
		for _, i := range d.Installations {
			p.Rows = append(p.Rows, row{"installation", i.Name, d.Deployment, subjectURL("resource", d.Deployment, "installation/"+i.Name, ""), i.State, i.TargetID + " / " + i.ExecutorID})
		}
	}
	targets, err := s.db.ListTargets()
	if err != nil {
		s.failure(w, r, err)
		return
	}
	for _, t := range targets {
		p.Rows = append(p.Rows, row{"target", t.ID, t.OS + " " + t.Architecture, subjectURL("target", "", t.ID, ""), "registered", "Last seen: " + stamp(t.LastSeenAt.String)})
		executors, err := s.db.ListExecutors(t.ID)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		for _, e := range executors {
			p.Rows = append(p.Rows, row{"executor", e.ID, t.ID, subjectURL("executor", "", e.ID, t.ID), e.Kind, "Last seen: " + stamp(e.LastSeenAt.String)})
		}
	}
	if slug, _, err := s.db.PlatformInstance(); err == nil {
		p.Rows = append(p.Rows, row{"platform", slug, "Infrastructure", subjectURL("platform", "", "", ""), "registered", "Hosts and modules"})
	} else if !errors.Is(err, store.ErrNotFound) {
		s.failure(w, r, err)
		return
	}
	if p.Query != "" {
		q := strings.ToLower(p.Query)
		selected := p.Rows[:0]
		for _, v := range p.Rows {
			if strings.Contains(strings.ToLower(v.Kind+" "+v.Name+" "+v.Context+" "+v.Detail), q) {
				selected = append(selected, v)
			}
		}
		p.Rows = selected
	}
	s.render(w, r, p)
}

func (s *Server) subject(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := page{Screen: "subject", Kind: q.Get("kind"), Deployment: q.Get("deployment"), Resource: q.Get("name"), Target: q.Get("target")}
	var err error
	switch p.Kind {
	case "deployment", "resource":
		err = s.deploymentSubject(&p)
	case "target", "executor":
		err = s.boundarySubject(&p)
	case "platform":
		err = s.platformSubject(&p)
	default:
		err = store.ErrNotFound
	}
	if err != nil {
		s.failure(w, r, err)
		return
	}
	s.render(w, r, p)
}

func (s *Server) deploymentSubject(p *page) error {
	repo, err := s.db.RepositoryByDeployment(p.Deployment)
	if err != nil {
		return err
	}
	view, err := s.db.ScopedStatus(repo, store.ViewSubject{Kind: store.SubjectDeployment, Deployment: p.Deployment})
	if err != nil {
		return err
	}
	var selected *store.ViewResource
	for i := range view.Resources {
		v := &view.Resources[i]
		if p.Kind == "deployment" && v.Kind == "deployment" || p.Kind == "resource" && v.Identity == p.Resource {
			selected = v
		}
	}
	if selected == nil {
		return store.ErrNotFound
	}
	p.Kind = selected.Kind
	p.Title = selected.Identity
	p.Subtitle = p.Deployment
	p.Desired = facts(selected.Desired)
	p.Live = facts(selected.Live)
	p.Observed = facts(selected.Runtime)
	p.CLI = command("status", "--deployment", p.Deployment)
	problems, err := s.readProblems(p.Deployment)
	if err != nil {
		return err
	}
	for _, v := range problems {
		if p.Kind == "deployment" || v.Resource == selected.Identity || v.Unit == strings.TrimPrefix(selected.Identity, "unit/") {
			p.Problems = append(p.Problems, v)
		}
	}
	filter := store.OperatorOperationFilter{Deployment: p.Deployment, Limit: 12}
	desired := ""
	for _, v := range view.Resources {
		if v.Kind == "deployment" {
			desired = stringFact(v.Desired, "desired_sha")
		}
	}
	p.Layers = []layer{{Name: "Desired", Headline: short(desired), Detail: "Accepted deployment revision"}, {Name: "Operation", Headline: "None recorded", Detail: "Acceptance does not queue an activation"}, {Name: "Live", Headline: "No live readback", Detail: "A successful transition has not been recorded"}, {Name: "Observed", Headline: "Never observed", Detail: "No current observation is available"}}
	switch p.Kind {
	case "unit":
		name := strings.TrimPrefix(selected.Identity, "unit/")
		filter.Unit = name
		p.ActionURL = "/actions/review"
		p.ActionRequest = &operatoraction.Request{Kind: operatoraction.KindUnitActivate, Deployment: p.Deployment, Unit: name}
		p.ActionLabel = "Review unit activation"
		if frozen, ok := selected.Desired["freeze"].(map[string]any); ok {
			p.Freeze = stringFact(frozen, "reason")
			p.Layers[0].Headline = short(stringFact(frozen, "revision"))
			p.Layers[0].Detail = "Frozen effective revision · deployment " + short(desired)
			p.ActionDisabled = "Frozen: " + p.Freeze
		}
		if stringFact(selected.Desired, "state") != store.UnitActive {
			p.ActionDisabled = "Only an active unit can be activated. Continue its lifecycle in the CLI."
		}
		if sha := stringFact(selected.Live, "sha"); sha != "" {
			p.Layers[2] = layer{Name: "Live", Headline: short(sha), Detail: "Last successful activation"}
		}
		if h, ok := selected.Runtime["current_health"].(map[string]any); ok {
			p.Layers[3] = layer{Name: "Observed", Headline: stringFact(h, "status"), Detail: "Observed: " + stamp(stringFact(h, "observed_at"))}
		}
		p.Reading = "Accepted configuration, completed activation and current health are separate facts."
		if p.Freeze != "" {
			p.Reading = "This version is intentionally frozen. Newer deployment revisions do not request an upgrade of this unit."
		}
		p.Points, err = s.db.BackupPoints(store.BackupPointFilter{Deployment: p.Deployment, Unit: name, Limit: 10})
		if err != nil {
			return err
		}
	case "installation":
		filter.Installation = strings.TrimPrefix(selected.Identity, "installation/")
		p.Layers[0] = layer{Name: "Desired", Headline: short(stringFact(selected.Desired, "version")), Detail: "Resolved artifact · " + stringFact(selected.Desired, "family")}
		if blocker := stringFact(selected.Desired, "blocker"); blocker != "" {
			p.Layers[0] = layer{Name: "Desired", Headline: "Blocked", Detail: blocker}
			p.ActionDisabled = blocker
		}
		p.Layers[2] = layer{Name: "Live", Headline: short(stringFact(selected.Live, "version")), Detail: "Last successful selection · " + stamp(stringFact(selected.Live, "at"))}
		p.Layers[3] = layer{Name: "Observed", Headline: short(stringFact(selected.Runtime, "selected_version")), Detail: "Selected · " + stamp(stringFact(selected.Runtime, "observed_at"))}
		p.Reading = "Selection applies to the next launch. An older running application is expected and is left open."
		p.ActionURL = "/actions/review"
		p.ActionRequest = &operatoraction.Request{Kind: operatoraction.KindInstallationActivate, Deployment: p.Deployment, Installation: filter.Installation}
		p.ActionLabel = "Review repeat installation"
		if stringFact(selected.Desired, "state") != store.UnitActive {
			p.ActionDisabled = "Only active installations can be selected."
		}
	case "deployment":
		p.Layers[2] = layer{Name: "Live", Headline: "Per-unit revisions", Detail: "Inspect each unit below"}
		p.Layers[3] = layer{Name: "Observed", Headline: "Per-subject readback", Detail: "Health is reported by each execution boundary"}
		for _, v := range view.Resources {
			if v.Kind == "deployment" {
				continue
			}
			p.Rows = append(p.Rows, row{v.Kind, v.Identity, p.Deployment, subjectURL("resource", p.Deployment, v.Identity, ""), stringFact(v.Desired, "state"), stringFact(v.Desired, "target")})
		}
		p.Reading = "The repository supplies accepted intent. Each unit and installation has its own execution and readback."
	case "backup":
		p.Backups, err = s.db.BackupDeclarations(repo.DeploymentID)
		if err != nil {
			return err
		}
		selectedBackups := p.Backups[:0]
		for _, b := range p.Backups {
			if "backup/"+b.ID == p.Resource {
				selectedBackups = append(selectedBackups, b)
			}
		}
		p.Backups = selectedBackups
		for _, v := range view.Resources {
			if v.Kind == "unit" && stringFact(v.Desired, "state") == store.UnitActive {
				p.Units = append(p.Units, strings.TrimPrefix(v.Identity, "unit/"))
			}
		}
		p.Points, err = s.db.BackupPoints(store.BackupPointFilter{Deployment: p.Deployment, Backup: strings.TrimPrefix(p.Resource, "backup/"), Limit: 10})
		if err != nil {
			return err
		}
		p.Reading = "Choose the unit whose data this capture will read. Review validates its effective live revision and configured destinations."
	default:
		p.Layers = nil
		p.Reading = "Declared intent and recorded observations for this exact resource."
	}
	ops, err := s.db.OperatorOperations(filter)
	if err != nil {
		return err
	}
	p.Operations = operationRows(ops)
	if len(p.Layers) > 0 && len(p.Operations) > 0 {
		o := p.Operations[0]
		aggregate, err := s.db.OperationViewByID(o.ID)
		if err != nil {
			return err
		}
		o.Status = aggregate.Status
		p.Layers[1] = layer{Name: "Operation", Headline: o.Status, Detail: o.Type + " · " + stamp(o.UpdatedAt), URL: o.URL}
	}
	return nil
}

func (s *Server) boundarySubject(p *page) error {
	filter := store.OperatorOperationFilter{Limit: 20}
	if p.Kind == "target" {
		t, err := s.db.TargetByID(p.Resource)
		if err != nil {
			return err
		}
		p.Title = t.ID
		p.Subtitle = "System execution boundary"
		p.Target = t.ID
		filter.Target = t.ID
		p.Desired = facts(map[string]any{"capabilities": t.Capabilities, "address": t.Address, "public_ipv4": t.PublicIPv4, "public_ipv6": t.PublicIPv6})
		p.Live = facts(map[string]any{"enrolled_at": t.EnrolledAt.String, "certificate_expires": t.CertNotAfter.String, "revoked_at": t.RevokedAt.String})
		p.Observed = facts(map[string]any{"last_seen_at": t.LastSeenAt.String, "os": t.OS, "os_version": t.OSVersion, "architecture": t.Architecture, "backup_primary": t.BackupPrimary, "backup_mirror": t.BackupMirror})
		p.Sources = t.ProviderFacts.Backup.Foundations
		p.CLI = command("target", "status", "--id", t.ID)
		es, err := s.db.ListExecutors(t.ID)
		if err != nil {
			return err
		}
		for _, e := range es {
			p.Rows = append(p.Rows, row{"executor", e.ID, t.ID, subjectURL("executor", "", e.ID, t.ID), e.Kind, stamp(e.LastSeenAt.String)})
		}
	} else {
		e, err := s.db.ExecutorByID(p.Target, p.Resource)
		if err != nil {
			return err
		}
		p.Title = e.TargetID + " / " + e.ID
		p.Subtitle = "User execution boundary"
		filter.Target = e.TargetID
		filter.Executor = e.ID
		p.Desired = facts(map[string]any{"kind": e.Kind, "os_subject": e.OSSubject, "capabilities": e.Capabilities})
		p.Live = facts(map[string]any{"enrolled_at": e.EnrolledAt.String, "certificate_expires": e.CertNotAfter.String})
		p.Observed = facts(map[string]any{"last_seen_at": e.LastSeenAt.String, "os": e.OS, "architecture": e.Architecture})
		p.CLI = command("executor", "status", "--target", e.TargetID)
		items, err := s.db.InstallationsOfExecutor(e.TargetID, e.ID)
		if err != nil {
			return err
		}
		for _, i := range items {
			p.Rows = append(p.Rows, row{"installation", i.Name, i.Deployment, subjectURL("resource", i.Deployment, "installation/"+i.Name, ""), i.State, short(i.SelectedVersion)})
		}
	}
	problems, err := s.readProblems("")
	if err != nil {
		return err
	}
	for _, v := range problems {
		if v.Target == p.Target && (p.Kind == "target" || v.Executor == p.Resource) {
			p.Problems = append(p.Problems, v)
		}
	}
	ops, err := s.db.OperatorOperations(filter)
	if err != nil {
		return err
	}
	p.Operations = operationRows(ops)
	p.Reading = "Enrollment and capabilities authorize work. Last seen is the most recent authenticated heartbeat."
	return nil
}

func (s *Server) platformSubject(p *page) error {
	slug, _, err := s.db.PlatformInstance()
	if err != nil {
		return err
	}
	p.Title = slug
	p.Subtitle = "Platform hosts and modules"
	p.CLI = command("platform", "--help")
	bindings, err := s.db.PlatformBindings()
	if err != nil {
		return err
	}
	for id, b := range bindings {
		p.Rows = append(p.Rows, row{b.Kind, id, b.Provider, "", b.State, "Live: " + b.LiveState.String})
		p.Observed = append(p.Observed, fact{id, b.ProviderIdentity.String})
	}
	sort.Slice(p.Rows, func(i, j int) bool { return p.Rows[i].Name < p.Rows[j].Name })
	if rev, err := s.db.DesiredPlatformRevision(); err == nil {
		p.CLI = command("platform", "plan", "--revision", rev.CommitSHA)
		p.Desired = []fact{{"Accepted revision", rev.CommitSHA}, {"Accepted at", rev.SubmittedAt}}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	problems, err := s.readProblems("")
	if err != nil {
		return err
	}
	for _, v := range problems {
		if strings.HasPrefix(v.Resource, "platform") {
			p.Problems = append(p.Problems, v)
		}
	}
	p.Reading = "Platform changes remain in the owning repository and operator CLI. Provider identities shown here are recorded facts, not a fresh provider probe."
	return nil
}

func (s *Server) operations(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	offset = max(0, offset)
	filter := store.OperatorOperationFilter{Status: q.Get("status"), Deployment: q.Get("deployment"), Target: q.Get("target"), Limit: 50, Offset: offset}
	list, err := s.db.OperatorOperations(filter)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	p := page{Screen: "operations", Title: "Operations", Subtitle: "Current work and bounded history across all initiating surfaces.", Operations: operationRows(list), Refresh: filter.Status == "running" || filter.Status == "queued", Query: filter.Status}
	if s.actions != nil && offset == 0 {
		submissions, err := s.actions.ListSubmissions(50)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		for _, item := range submissions {
			review, err := s.actions.GetReview(item.ReviewID)
			if err != nil {
				s.failure(w, r, err)
				return
			}
			if filter.Deployment != "" && review.Request.Deployment != filter.Deployment {
				continue
			}
			p.Submissions = append(p.Submissions, submissionRow{item.ID, review.Subject, review.Kind, item.Status, item.Failure, item.UpdatedAt, submissionPath(item.ID)})
		}
	}
	if len(list) == 50 {
		q.Set("offset", strconv.Itoa(offset+50))
		p.NextURL = "/operations?" + q.Encode()
	}
	if offset > 0 {
		q.Set("offset", strconv.Itoa(max(0, offset-50)))
		p.PreviousURL = "/operations?" + q.Encode()
	}
	s.render(w, r, p)
}

func (s *Server) operation(w http.ResponseWriter, r *http.Request) {
	v, err := s.db.OperationViewByID(r.PathValue("id"))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	p := page{Screen: "operation", Title: "Operation " + short(v.ID), Subtitle: v.ID, View: &v, Refresh: v.Status == store.OperationPending, CLI: command("operation", "show", v.ID)}
	if err := s.operationReadback(&p, v); err != nil {
		s.failure(w, r, err)
		return
	}
	s.render(w, r, p)
}

func operationRows(list []store.OperatorOperation) []operation {
	out := make([]operation, 0, len(list))
	for _, v := range list {
		o := operation{OperatorOperation: v, URL: operationURL(v.ID), Subject: v.Deployment}
		if v.Unit != "" {
			o.Subject += " / " + v.Unit
			o.SubjectURL = subjectURL("resource", v.Deployment, "unit/"+v.Unit, "")
		} else if v.Installation != "" {
			o.Subject += " / " + v.Installation
			o.SubjectURL = subjectURL("resource", v.Deployment, "installation/"+v.Installation, "")
		} else if v.Deployment != "" {
			o.SubjectURL = subjectURL("deployment", v.Deployment, "", "")
		} else {
			o.Subject = v.Target
			if v.Type == "platform.apply" {
				o.Subject = "Platform"
				o.SubjectURL = subjectURL("platform", "", "", "")
			} else {
				o.SubjectURL = subjectURL("target", "", v.Target, "")
			}
		}
		out = append(out, o)
	}
	return out
}
func subjectURL(kind, deployment, name, target string) string {
	q := url.Values{"kind": {kind}}
	if deployment != "" {
		q.Set("deployment", deployment)
	}
	if name != "" {
		q.Set("name", name)
	}
	if target != "" {
		q.Set("target", target)
	}
	return "/subjects?" + q.Encode()
}
func operationURL(id string) string { return "/operations/" + url.PathEscape(id) }
func stringFact(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
func short(s string) string {
	if s == "" {
		return "Not recorded"
	}
	if len(s) > 18 {
		return s[:12] + "…"
	}
	return s
}
func stamp(s string) string {
	if s == "" {
		return "Never observed"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("02 Jan 15:04:05 UTC")
}
func badge(s string) string {
	switch s {
	case "failed", "degraded", "unreachable", "revoked":
		return "error"
	case "running", "queued", "pending", "preparing":
		return "info"
	case "healthy", "succeeded":
		return "success"
	case "stale", "frozen":
		return "warning"
	default:
		return "neutral"
	}
}
func facts(m map[string]any) []fact {
	var out []fact
	for key, v := range m {
		value := ""
		switch x := v.(type) {
		case nil:
			value = "Not recorded"
		case string:
			value = x
			if value == "" {
				value = "Not recorded"
			}
		case map[string]any:
			for _, nested := range facts(x) {
				out = append(out, fact{strings.ReplaceAll(key, "_", " ") + " · " + nested.Name, nested.Value})
			}
			continue
		case []string:
			value = strings.Join(x, ", ")
		default:
			b, e := json.Marshal(v)
			if e == nil {
				value = string(b)
			}
		}
		out = append(out, fact{strings.ReplaceAll(key, "_", " "), value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func command(parts ...string) string {
	out := []string{"wepwawet"}
	for _, v := range parts {
		if v == "" || strings.IndexFunc(v, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._/:=", r))
		}) >= 0 {
			out = append(out, "'"+strings.ReplaceAll(v, "'", "'\"'\"'")+"'")
		} else {
			out = append(out, v)
		}
	}
	return strings.Join(out, " ")
}
