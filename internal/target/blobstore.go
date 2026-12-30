package target

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/blob"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/instance"
)

// ArtifactStoreCapability approves a target to serve the generic artifact
// blob store on its Tailnet address.
const ArtifactStoreCapability = "artifact-store"

// blobLeaf is the artifact-store server certificate, issued and renewed
// through the machine API over the target's own mTLS channel and hot-reloaded
// per handshake.
type blobLeaf struct {
	mu       sync.RWMutex
	cert     tls.Certificate
	certFile string
	keyFile  string
}

func (l *blobLeaf) get() (tls.Certificate, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cert, len(l.cert.Certificate) > 0
}

// needsRenew reports whether no usable leaf is loaded or the loaded one has
// entered the renewal window.
func (l *blobLeaf) needsRenew(window time.Duration) bool {
	cert, ok := l.get()
	if !ok {
		return true
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return true
	}
	return certfile.NeedsRenew(parsed, time.Now(), window)
}

// renew generates a fresh local key, asks the machine API to sign the blob
// server certificate and atomically replaces the pair. Failure leaves the
// previous pair in place.
func (l *blobLeaf) renew(ctx context.Context, client *http.Client, api string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: instance.Current().TLSServerName},
	}, key)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		api+"/api/v1/sign-blob", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("sign-blob: HTTP %d: %s", response.StatusCode, bytes.TrimSpace(message))
	}
	var signed struct {
		Certificate string `json:"certificate"`
		Chain       string `json:"chain"`
	}
	if err := json.NewDecoder(response.Body).Decode(&signed); err != nil {
		return err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	bundle := signed.Certificate
	if signed.Chain != "" {
		bundle += "\n" + signed.Chain
	}
	if err := certfile.AtomicReplace(l.certFile, l.keyFile, bundle, keyPEM); err != nil {
		return err
	}
	cert, err := certfile.LoadPair(l.certFile, l.keyFile)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.cert = cert
	l.mu.Unlock()
	return nil
}

// serveBlobStore runs the Tailnet-only mTLS blob listener until ctx ends. It
// owns the server leaf's issuance and renewal; the byte store itself carries
// no credential and no registry state.
func serveBlobStore(ctx context.Context, cfg Config, client *http.Client) error {
	store, err := blob.NewStore(cfg.BlobRoot)
	if err != nil {
		return err
	}
	leaf := &blobLeaf{
		certFile: filepath.Join(cfg.StateDir, "blob-tls.crt"),
		keyFile:  filepath.Join(cfg.StateDir, "blob-tls.key"),
	}
	if cert, err := certfile.LoadPair(leaf.certFile, leaf.keyFile); err == nil {
		leaf.cert = cert
	}
	window := cfg.CertWindow
	if window <= 0 {
		window = certfile.DefaultWindow
	}
	for leaf.needsRenew(window) {
		if err := leaf.renew(ctx, client, cfg.API); err == nil {
			cfg.Log.Info("blob store certificate issued")
			break
		} else {
			if _, loaded := leaf.get(); loaded {
				// A loaded leaf inside the window still serves; renewal
				// continues on the ticker.
				cfg.Log.Warn("blob store certificate renewal failed", "error", err)
				break
			}
			cfg.Log.Warn("blob store certificate unavailable", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}

	caPEM, err := os.ReadFile(cfg.Files.CA)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("target: ca.pem contained no certificates")
	}
	server := &http.Server{
		Addr:    cfg.BlobListen,
		Handler: blob.Handler(store, cfg.Log),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientCAs:  pool,
			ClientAuth: tls.RequireAndVerifyClientCert,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, ok := leaf.get()
				if !ok {
					return nil, errors.New("blob store has no certificate yet")
				}
				return &cert, nil
			},
		},
		ReadHeaderTimeout: 10 * time.Second,
	}
	every := cfg.RenewEvery
	if every <= 0 {
		every = 6 * time.Hour
	}
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !leaf.needsRenew(window) {
					continue
				}
				if err := leaf.renew(ctx, client, cfg.API); err != nil {
					cfg.Log.Warn("blob store certificate renewal failed", "error", err)
				} else {
					cfg.Log.Info("blob store certificate renewed")
				}
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	cfg.Log.Info("blob store listening", "address", cfg.BlobListen, "root", cfg.BlobRoot)
	if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
