package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/nostreka/wepwawet/internal/operatoraction"
	"github.com/nostreka/wepwawet/internal/store"
)

func (s *Server) createReview(w http.ResponseWriter, r *http.Request) {
	if s.actions == nil {
		http.Error(w, "Actions are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid action request.", http.StatusBadRequest)
		return
	}
	q := r.PostForm
	review, err := s.actions.Review(r.Context(), operatoraction.Request{
		Kind: q.Get("kind"), Deployment: q.Get("deployment"), Unit: q.Get("unit"),
		Installation: q.Get("installation"), Backup: q.Get("backup"), Source: q.Get("source"), Target: q.Get("target"),
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.failure(w, r, err)
			return
		}
		// Domain/provider errors are never reflected into browser copy.
		s.log.Warn("operator review unavailable", "error", err)
		http.Error(w, "This action cannot be reviewed from the current facts. Open the subject again or inspect it with the operator CLI.", http.StatusConflict)
		return
	}
	http.Redirect(w, r, reviewPath(review.ID), http.StatusSeeOther)
}

func reviewPath(id string) string     { return "/actions/reviews/" + url.PathEscape(id) }
func submissionPath(id string) string { return "/actions/submissions/" + url.PathEscape(id) }

func (s *Server) showReview(w http.ResponseWriter, r *http.Request) {
	if s.actions == nil {
		http.NotFound(w, r)
		return
	}
	review, err := s.actions.GetReview(r.PathValue("id"))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	if submission, err := s.actions.SubmissionForReview(review.ID); err == nil {
		http.Redirect(w, r, submissionPath(submission.ID), http.StatusSeeOther)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.failure(w, r, err)
		return
	}
	s.renderReview(w, r, review, "")
}

func (s *Server) renderReview(w http.ResponseWriter, r *http.Request, review operatoraction.Review, alert string) {
	p := page{Screen: "review", Title: "Review " + review.Kind, Subtitle: review.Subject,
		Review: &review, Alert: alert, ActionURL: reviewPath(review.ID) + "/execute", CLI: actionCLI(review.Request)}
	for _, v := range review.Identities {
		p.Desired = append(p.Desired, fact{v.Name, v.Value})
	}
	p.Rows = []row{actionSubject(review.Request, review.Subject)}
	s.render(w, r, p)
}

func (s *Server) execute(w http.ResponseWriter, r *http.Request) {
	if s.actions == nil {
		http.NotFound(w, r)
		return
	}
	review, err := s.actions.GetReview(r.PathValue("id"))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid confirmation.", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("confirm") != review.Subject {
		s.renderReview(w, r, review, "Enter the exact subject name to confirm this scope.")
		return
	}
	// A disconnected browser must not cancel accepted preparation. The domain
	// persists its submission before external work and owns deduplication.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
	defer cancel()
	submission, err := s.actions.Execute(ctx, review.ID)
	if err != nil {
		switch {
		case errors.Is(err, operatoraction.ErrStale):
			s.renderReview(w, r, review, "Inputs changed after this review. Return to the subject and review the current scope before executing.")
		case errors.Is(err, operatoraction.ErrBlocked):
			s.renderReview(w, r, review, "This action is blocked. Resolve the blocker and create a new review.")
		default:
			s.failure(w, r, err)
		}
		return
	}
	http.Redirect(w, r, submissionPath(submission.ID), http.StatusSeeOther)
}

func (s *Server) submission(w http.ResponseWriter, r *http.Request) {
	if s.actions == nil {
		http.NotFound(w, r)
		return
	}
	submission, err := s.actions.GetSubmission(r.PathValue("id"))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	review, err := s.actions.GetReview(submission.ReviewID)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	p := page{Screen: "submission", Title: "Action " + submission.Status, Subtitle: review.Subject,
		Review: &review, Submission: &submission, View: submission.Operation,
		Refresh: submission.Status == "preparing" || submission.Status == store.OperationPending,
		CLI:     actionCLI(review.Request), Rows: []row{actionSubject(review.Request, review.Subject)}}
	for _, v := range review.Identities {
		p.Desired = append(p.Desired, fact{v.Name, v.Value})
	}
	if p.View != nil {
		p.CLI = command("operation", "show", p.View.ID)
		if err := s.operationReadback(&p, *p.View); err != nil {
			s.failure(w, r, err)
			return
		}
	}
	s.render(w, r, p)
}

func actionSubject(r operatoraction.Request, subject string) row {
	kind, name, target := "deployment", "", ""
	if r.Unit != "" {
		kind, name = "resource", "unit/"+r.Unit
	}
	if r.Installation != "" {
		kind, name = "resource", "installation/"+r.Installation
	}
	if r.Source != "" {
		kind, name, target = "target", r.Target, ""
	}
	return row{Kind: "subject", Name: subject, URL: subjectURL(kind, r.Deployment, name, target), Detail: "Inspect current facts or start a new review"}
}

func actionCLI(r operatoraction.Request) string {
	if r.Source != "" {
		return command("backup", "points", "--source", r.Source)
	}
	return command("status", "--deployment", r.Deployment)
}
