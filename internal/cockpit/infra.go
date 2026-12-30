package cockpit

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
)

const infraPath = "/operations/infra"

type infraItem struct {
	Title, Description, Label, URL string
	Active                         bool
}

type infraPage struct {
	store.InfraSnapshot
	Tab, Selection, Book, Name string
	Items                      []infraItem
	Related                    []infra.Operation
	Triggers                   []infra.Automation
	LatestTrigger              *infra.Event
	Action                     *infra.Operation
	Step                       *infra.Step
	Inputs                     []infraField
	History                    []store.InfraRun
	Review                     *store.InfraReview
	Stale                      bool
}

func (*infraPage) Controller() string {
	return infra.ControllerBoundary()
}

type infraField struct {
	infra.Input
	Options []string
}

func infraCommand(name, mode string) string {
	return "nosop " + map[string]string{"check": "-c ", "verify": "-V "}[mode] + name
}

func infraCounts(r store.InfraRun) string {
	var parts []string
	for _, n := range []struct {
		count *int
		title string
	}{{r.Added, "add"}, {r.Changed, "change"}, {r.Removed, "remove"}} {
		if n.count != nil {
			parts = append(parts, fmt.Sprintf("%s %d", n.title, *n.count))
		}
	}
	if len(parts) == 0 {
		return "No change counts reported"
	}
	label := "Reported"
	if r.Mode == "check" {
		label = "Check"
	}
	return label + " · " + strings.Join(parts, " · ")
}

func (s *Server) infrastructure(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v := &infraPage{Tab: q.Get("tab"), Selection: q.Get("select")}
	p := page{Screen: "operations", Title: "Operations", Subtitle: "Ansible and Terraform operations.", Infra: v, Query: strings.TrimSpace(q.Get("q"))}
	c, err := s.db.InfraCatalog()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.failure(w, r, err)
		return
	}
	v.InfraSnapshot = c
	t, e := time.Parse(time.RFC3339, c.ObservedAt)
	v.Stale = e != nil || time.Since(t) > 15*time.Minute
	if v.Tab == "" {
		v.Tab = "playbooks"
	}
	switch v.Tab {
	case "history":
		v.Name, v.Book = q.Get("name"), q.Get("book")
		offset, _ := strconv.Atoi(q.Get("offset"))
		offset = max(0, offset)
		v.History, err = s.db.InfraHistory(v.Name, v.Book, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		if len(v.History) > 50 {
			v.History = v.History[:50]
			q.Set("offset", strconv.Itoa(offset+50))
			p.NextURL = infraPath + "?" + q.Encode()
		}
		if offset > 0 {
			q.Set("offset", strconv.Itoa(max(0, offset-50)))
			p.PreviousURL = infraPath + "?" + q.Encode()
		}
		for _, run := range v.History {
			if run.Finished == "" {
				p.Refresh = true
			}
		}
	case "playbooks", "terraform", "automations", "run":
		v.selectItem(p.Query, q.Get("mode"))
		for _, a := range v.Triggers {
			if a.Kind == "ansible" {
				v.LatestTrigger, err = s.db.LatestInfraTrigger(v.Book)
				if err != nil {
					s.failure(w, r, err)
					return
				}
				break
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	s.render(w, r, p)
}

func (v *infraPage) selectItem(query, mode string) {
	add := func(id, title, description, label, search string) bool {
		haystack := strings.ToLower(strings.Join([]string{title, description, label, search}, " "))
		for _, word := range strings.Fields(strings.ToLower(query)) {
			if !strings.Contains(haystack, word) {
				return false
			}
		}
		if v.Selection == "" {
			v.Selection = id
		}
		values := url.Values{"tab": {v.Tab}, "select": {id}}
		if query != "" {
			values.Set("q", query)
		}
		v.Items = append(v.Items, infraItem{title, description, label, infraPath + "?" + values.Encode() + "#selection", v.Selection == id})
		return v.Selection == id
	}
	byFile := map[string][]infra.Operation{}
	for _, o := range v.Operations {
		for _, src := range o.Sources {
			byFile[src] = append(byFile[src], o)
		}
	}
	switch v.Tab {
	case "playbooks":
		for _, book := range v.Playbooks {
			var names []string
			var search strings.Builder
			for _, o := range byFile[book] {
				names = append(names, o.Name)
				search.WriteString(" " + o.Summary + " " + o.Target)
			}
			for _, a := range v.Automations {
				if a.Playbook == book {
					search.WriteString(" " + a.Name + " " + a.Target + " " + a.Trigger)
				}
			}
			if add(book, path.Base(book), strings.Join(names, " · "), path.Base(path.Dir(book)), search.String()) {
				v.Book = book
				v.Related = byFile[book]
				for _, a := range v.Automations {
					if a.Playbook == book {
						v.Triggers = append(v.Triggers, a)
					}
				}
			}
		}
	case "automations":
		for _, a := range v.Automations {
			kind := "Installed by Ansible"
			if a.Kind == "ansible" {
				kind = "Calls Ansible"
			}
			if add(a.Name, a.Name, a.Trigger+" · "+a.Target, kind, a.Effect+" "+a.Playbook+" "+a.Tag+" "+a.Source) {
				v.Book = a.Playbook
				v.Triggers = []infra.Automation{a}
			}
		}
	case "terraform", "run":
		for _, o := range v.Operations {
			if v.Tab == "terraform" && o.Executor != "terraform" {
				continue
			}
			if add(o.Name, o.Name, o.Target, o.Executor, o.Summary+" "+strings.Join(o.Sources, " ")) {
				v.Related = []infra.Operation{o}
				if v.Tab != "run" {
					continue
				}
				v.Action = &o
				for _, step := range o.Steps {
					if step.Mode == mode || mode == "" && (v.Step == nil || step.Mode == "check") {
						v.Step = &step
					}
				}
				if v.Step == nil || v.Step.Blocked != "" {
					continue
				}
				for _, in := range v.Step.Inputs {
					field := infraField{Input: in}
					if in.Host || in.Name == "NOSOP_LIMIT" {
						field.Host = true
						for _, h := range v.Hosts {
							if in.Accepts(h) {
								field.Options = append(field.Options, h)
							}
						}
					}
					v.Inputs = append(v.Inputs, field)
				}
			}
		}
	}
}

func (s *Server) infraProblem(w http.ResponseWriter, r *http.Request, err error) {
	var message string
	switch {
	case errors.Is(err, store.ErrBusy):
		message = "The controller is busy. No work was queued. Retry this review after the current operation finishes."
	case errors.Is(err, store.ErrOperatorActionStale):
		message = "This review expired or the catalog changed. Refresh the catalog and review the current scope."
	case errors.Is(err, store.ErrOperatorActionBlocked):
		message = "The operation, mode, confirmation or parameters do not match this catalog. Check the selected scope."
	default:
		s.failure(w, r, err)
		return
	}
	s.render(w, r, page{Screen: "operations", Title: "Review required", Alert: message, Infra: &infraPage{Tab: "problem"}})
}

func (s *Server) reviewInfra(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		http.Error(w, "Invalid request", 400)
		return
	}
	params := map[string]string{}
	for k, values := range r.PostForm {
		if len(values) != 1 {
			http.Error(w, "Duplicate field", 400)
			return
		}
		if slices.Contains([]string{"revision", "name", "mode", "csrf_token"}, k) {
			continue
		}
		params[k] = values[0]
	}
	f := r.PostForm
	review, err := s.db.ReviewInfra(f.Get("revision"), f.Get("name"), f.Get("mode"), params)
	if err != nil {
		s.infraProblem(w, r, err)
		return
	}
	http.Redirect(w, r, infraPath+"/reviews/"+review.ID, http.StatusSeeOther)
}

func (s *Server) showInfraReview(w http.ResponseWriter, r *http.Request) {
	review, err := s.db.InfraReview(r.PathValue("id"))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	if review.OperationID != "" {
		http.Redirect(w, r, infraPath+"?tab=history&name="+url.QueryEscape(review.Name)+"#run-"+review.ID, http.StatusSeeOther)
		return
	}
	s.render(w, r, page{Screen: "operations", Title: "Review " + review.Mode, Subtitle: review.Name,
		Infra: &infraPage{Tab: "review", Review: &review}, ActionURL: infraPath + "/reviews/" + review.ID + "/execute"})
}

func (s *Server) executeInfra(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil || len(r.PostForm["confirm"]) != 1 {
		http.Error(w, "Invalid confirmation", 400)
		return
	}
	id := r.PathValue("id")
	if _, err := s.db.ExecuteInfra(id, r.PostForm.Get("confirm")); err != nil {
		s.infraProblem(w, r, err)
		return
	}
	http.Redirect(w, r, infraPath+"/reviews/"+url.PathEscape(id), http.StatusSeeOther)
}
