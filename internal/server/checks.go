package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
)

const maxCheckRequestBytes = 16 << 10

// requestCheck queues one granted check under the ID its requester chose.
// Repeating the request returns the state of that one check.
func (s *Server) requestCheck(w http.ResponseWriter, r *http.Request) {
	requester, ok := s.requireCheckRequester(w, r)
	if !ok {
		return
	}
	var body struct {
		Revision   string            `json:"revision"`
		Name       string            `json:"name"`
		Mode       string            `json:"mode"`
		Parameters map[string]string `json:"parameters"`
		Expires    string            `json:"expires"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCheckRequestBytes))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid check request")
		return
	}
	run, err := s.store.RequestCheck(requester.Deployment, requester.Secret, infra.Request{
		ID: r.PathValue("id"), Revision: body.Revision, Name: body.Name, Mode: body.Mode, Parameters: body.Parameters, Expires: body.Expires,
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, run)
	case errors.Is(err, infra.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid check request")
	case errors.Is(err, store.ErrNotGranted):
		writeError(w, http.StatusForbidden, "this check is not granted")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "this ID belongs to a different request")
	case errors.Is(err, store.ErrExpired):
		writeError(w, http.StatusGone, "the request expired before it was accepted; nothing ran")
	case errors.Is(err, store.ErrOperatorActionStale):
		writeError(w, http.StatusPreconditionFailed, "the catalog has another revision or is out of date; nothing ran")
	case errors.Is(err, store.ErrOperatorActionBlocked):
		writeError(w, http.StatusUnprocessableEntity, "the catalog does not allow this mode or these parameters; nothing ran")
	case errors.Is(err, store.ErrBusy):
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "the controller is busy; nothing was queued")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no infrastructure catalog has been reported")
	default:
		s.log.Error("check request failed", "requester", requester.Deployment, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// checkRun serves a check only to the deployment that requested it.
func (s *Server) checkRun(w http.ResponseWriter, r *http.Request) {
	requester, ok := s.requireCheckRequester(w, r)
	if !ok {
		return
	}
	run, err := s.store.CheckRun(requester.Deployment, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such check")
		return
	}
	if err != nil {
		s.log.Error("check read failed", "requester", requester.Deployment, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// requireCheckRequester identifies the deployment and the secret it presented.
// Which checks that secret covers is decided with the request.
func (s *Server) requireCheckRequester(w http.ResponseWriter, r *http.Request) (store.CheckRequester, bool) {
	presented := presentedBearer(r)
	if presented == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return store.CheckRequester{}, false
	}
	requesters, err := s.store.CheckRequesters()
	tried := map[[2]string]bool{}
	for _, requester := range requesters {
		secret := [2]string{requester.Deployment, requester.Secret}
		if tried[secret] {
			continue
		}
		tried[secret] = true
		var match bool
		if match, err = s.isSecret(r, requester.Deployment, requester.Secret, presented); err != nil {
			break
		}
		if match {
			return requester, true
		}
	}
	if err != nil {
		s.log.Error("check requester lookup failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "check requesters cannot be verified")
		return store.CheckRequester{}, false
	}
	writeError(w, http.StatusUnauthorized, "unauthorized")
	return store.CheckRequester{}, false
}
