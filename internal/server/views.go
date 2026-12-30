package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/store"
)

type statusViewResponse struct {
	View string `json:"view"`
	store.StatusView
}

type problemsViewResponse struct {
	View     string             `json:"view"`
	Subject  store.ViewSubject  `json:"subject"`
	Problems []store.Diagnostic `json:"problems"`
}

type historyViewResponse struct {
	View    string               `json:"view"`
	Subject store.ViewSubject    `json:"subject"`
	Events  []store.HistoryEvent `json:"events"`
}

func (s *Server) statusView(w http.ResponseWriter, r *http.Request) {
	repository, subject, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	view, err := s.store.ScopedStatus(repository, subject)
	if err != nil {
		s.writeViewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusViewResponse{View: "status", StatusView: view})
}

func (s *Server) problemsView(w http.ResponseWriter, r *http.Request) {
	repository, subject, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	problems, err := s.store.ScopedProblems(repository, subject)
	if err != nil {
		s.writeViewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, problemsViewResponse{
		View: "problems", Subject: subjectWithIdentity(repository, subject), Problems: problems,
	})
}

func (s *Server) historyView(w http.ResponseWriter, r *http.Request) {
	repository, subject, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	events, err := s.store.ScopedHistory(repository, subject, limit)
	if err != nil {
		s.writeViewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, historyViewResponse{
		View: "history", Subject: subjectWithIdentity(repository, subject), Events: events,
	})
}

func (s *Server) impactView(w http.ResponseWriter, r *http.Request) {
	repository, subject, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	if subject.Kind == store.SubjectRepository {
		writeError(w, http.StatusBadRequest, "impact needs a deployment subject")
		return
	}
	commit, ok := readRevisionCommit(w, r)
	if !ok {
		return
	}
	impact, err := s.revisions.Impact(r.Context(), repository, commit, subject)
	if err != nil {
		s.writeCandidateError(w, repository, commit, err)
		return
	}
	writeJSON(w, http.StatusOK, impact)
}

func (s *Server) readSubject(w http.ResponseWriter, r *http.Request) (store.Repository, store.ViewSubject, bool) {
	repository, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return store.Repository{}, store.ViewSubject{}, false
	}
	query := r.URL.Query()
	deployment := strings.TrimSpace(query.Get("deployment"))
	unit := strings.TrimSpace(query.Get("unit"))
	resource := strings.TrimSpace(query.Get("resource"))
	if unit != "" && resource != "" {
		writeError(w, http.StatusBadRequest, "select either unit or resource, not both")
		return store.Repository{}, store.ViewSubject{}, false
	}
	subject := store.ViewSubject{Kind: store.SubjectRepository}
	switch {
	case deployment == "" && (unit != "" || resource != ""):
		writeError(w, http.StatusBadRequest, "unit and resource selectors need deployment")
		return store.Repository{}, store.ViewSubject{}, false
	case deployment != "" && unit != "":
		subject = store.ViewSubject{Kind: store.SubjectUnit, Deployment: deployment, Unit: unit}
	case deployment != "" && resource != "":
		subject = store.ViewSubject{Kind: store.SubjectResource, Deployment: deployment, Resource: resource}
	case deployment != "":
		subject = store.ViewSubject{Kind: store.SubjectDeployment, Deployment: deployment}
	}
	if repository.DeploymentID == 0 && subject.Kind != store.SubjectRepository ||
		repository.DeploymentID != 0 && deployment != "" && deployment != repository.Deployment {
		writeError(w, http.StatusForbidden, store.ErrScope.Error())
		return store.Repository{}, store.ViewSubject{}, false
	}
	return repository, subject, true
}

func subjectWithIdentity(repository store.Repository, subject store.ViewSubject) store.ViewSubject {
	switch subject.Kind {
	case store.SubjectRepository:
		subject.Identity = fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID)
	case store.SubjectDeployment:
		subject.Identity = "deployment/" + subject.Deployment
	case store.SubjectUnit:
		subject.Identity = "unit/" + subject.Unit
	case store.SubjectResource:
		subject.Identity = subject.Resource
	}
	return subject
}

func (s *Server) writeViewError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrScope):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "subject not found")
	default:
		s.log.Error("agent view failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
