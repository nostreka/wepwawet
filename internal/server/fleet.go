package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/store"
)

// fleetView serves the value-free fleet projection to a granted reader. The
// bearer is one consumer deployment's own declared generated password, so no
// repository bearer, owner session or machine certificate authorizes it.
func (s *Server) fleetView(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.requireFleetReader(w, r)
	if !ok {
		return
	}
	view, err := s.store.FleetView()
	if err != nil {
		s.log.Error("fleet view failed", "reader", reader.Deployment, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, view.Document())
}

// operationsView serves the infrastructure operations and their last known
// runs to the same readers. Nothing here can start one.
func (s *Server) operationsView(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.requireFleetReader(w, r)
	if !ok {
		return
	}
	view, err := s.store.OperationsView()
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no infrastructure catalog has been reported")
		return
	}
	if err != nil {
		s.log.Error("operations view failed", "reader", reader.Deployment, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) requireFleetReader(w http.ResponseWriter, r *http.Request) (store.FleetReader, bool) {
	reader, err := s.authenticateFleetReader(r)
	if err != nil {
		s.log.Error("fleet reader lookup failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "fleet readers cannot be verified")
		return reader, false
	}
	if reader.Deployment == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return reader, false
	}
	return reader, true
}

// authenticateFleetReader compares the presented bearer with the current
// authority generation of every granted reader's secret. An absent generation
// simply does not match; an unreachable authority is an error, never a match.
func (s *Server) authenticateFleetReader(r *http.Request) (store.FleetReader, error) {
	presented := presentedBearer(r)
	if presented == "" {
		return store.FleetReader{}, nil
	}
	readers, err := s.store.FleetReaders()
	if err != nil {
		return store.FleetReader{}, err
	}
	for _, reader := range readers {
		if match, err := s.isSecret(r, reader.Deployment, reader.Secret, presented); err != nil || match {
			return reader, err
		}
	}
	return store.FleetReader{}, nil
}

func presentedBearer(r *http.Request) string {
	presented, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found {
		return ""
	}
	return strings.TrimSpace(presented)
}

func (s *Server) isSecret(r *http.Request, deployment, secret, presented string) (bool, error) {
	value, err := s.authority.ReadValue(r.Context(), authority.SecretPath(deployment, secret, ""))
	if errors.Is(err, authority.ErrAbsent) || (err == nil && value == "") {
		return false, nil
	}
	return err == nil && subtle.ConstantTimeCompare([]byte(value), []byte(presented)) == 1, err
}
