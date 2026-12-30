package machine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
)

func (s *Server) infraCatalog(w http.ResponseWriter, r *http.Request) {
	target, executor, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	controller, operator := infra.Controller(), infra.Operator()
	if controller == "" || operator == "" || target != controller || executor != operator {
		writeError(w, http.StatusForbidden, "not the infrastructure controller")
		return
	}
	var c infra.Catalog
	if !decodeInfra(w, r, 1<<20, &c) {
		return
	}
	finishInfra(w, s.store.RecordInfraCatalog(target, executor, c))
}

func (s *Server) infraEvent(w http.ResponseWriter, r *http.Request) {
	target, executor, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	if executor == "" {
		writeError(w, http.StatusForbidden, "user executor required")
		return
	}
	var e infra.Event
	if !decodeInfra(w, r, 64<<10, &e) {
		return
	}
	finishInfra(w, s.store.RecordInfraEvent(target, executor, e))
}

func decodeInfra(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid infrastructure report")
		return false
	}
	return true
}

func finishInfra(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		w.WriteHeader(http.StatusOK)
	case errors.Is(err, infra.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid infrastructure record")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusForbidden, "active nosop installation required")
	default:
		writeError(w, http.StatusInternalServerError, "could not save infrastructure report")
	}
}
