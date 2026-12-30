package blob

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/nostreka/wepwawet/internal/identity"
)

// Handler serves the byte store to exactly one caller: the control plane's
// registry client leaf. Every request must arrive over mTLS carrying the
// reserved registry URI SAN; target and product identities are refused.
func Handler(store *Store, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	authorized := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return "", false
		}
		for _, uri := range r.TLS.PeerCertificates[0].URIs {
			if uri.String() == identity.RegistryClientURI() {
				digest := r.PathValue("digest")
				if !ValidDigest(digest) {
					http.Error(w, "invalid digest", http.StatusBadRequest)
					return "", false
				}
				return digest, true
			}
		}
		log.Warn("blob request refused", "subject", r.TLS.PeerCertificates[0].Subject.String())
		http.Error(w, "not the registry client", http.StatusForbidden)
		return "", false
	}
	mux.HandleFunc("GET /blob/v1/blobs/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest, ok := authorized(w, r)
		if !ok {
			return
		}
		file, size, err := store.Open(digest)
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "unknown blob", http.StatusNotFound)
			return
		}
		if err != nil {
			log.Error("blob open failed", "digest", digest, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		http.ServeContent(w, r, "", time.Time{}, file)
	})
	mux.HandleFunc("PUT /blob/v1/blobs/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest, ok := authorized(w, r)
		if !ok {
			return
		}
		created, err := store.Put(digest, r.Body)
		if errors.Is(err, ErrDigestMismatch) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			log.Error("blob write failed", "digest", digest, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if created {
			log.Info("blob stored", "digest", digest)
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("DELETE /blob/v1/blobs/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest, ok := authorized(w, r)
		if !ok {
			return
		}
		if err := store.Delete(digest); err != nil {
			log.Error("blob delete failed", "digest", digest, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Info("blob deleted", "digest", digest)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
