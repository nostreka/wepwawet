package blob

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
)

// registrySigner issues the registry client leaf through the constrained
// target PKI role.
type registrySigner interface {
	SignCSR(ctx context.Context, csrPEM, uriSAN, ttl string) (authority.SignedCertificate, error)
}

// Leaf owns the control plane's registry client identity in one directory.
// Certificate is the per-handshake source a Client is dialed with.
type Leaf struct {
	signer registrySigner
	dir    string
}

// NewLeaf binds the identity in dir to the authority that issues it.
func NewLeaf(signer registrySigner, dir string) *Leaf {
	return &Leaf{signer: signer, dir: dir}
}

// Certificate loads the registry client identity, provisioning or renewing it
// through the authority when missing or inside the renewal window.
func (l *Leaf) Certificate(ctx context.Context) (tls.Certificate, error) {
	return clientLeaf(ctx, l.signer, l.dir)
}

// clientLeaf loads the identity from dir, issuing a new leaf when the stored
// one is missing or due for renewal. The private key is generated locally and
// never leaves the host.
//
// Issuance is serialized by the directory rather than by any one Leaf, because
// the thing being protected is the file pair: certfile.AtomicReplace writes
// through fixed .new and .prev names, so two overlapping renewals leave a
// certificate that does not match the key beside it. The long-running server
// and an operator's artifact command hold separate Leaf values in separate
// processes over the same default directory, and an advisory file lock is the
// only guard that covers both. A reader never takes it: a fresh pair is
// returned before the lock, and certfile.LoadPair falls back to the previous
// pair if it reads one mid-replacement. Waiting for the lock stays cancellable
// through ctx, like every other wait an artifact command can be caught in.
func clientLeaf(ctx context.Context, signer registrySigner, dir string) (tls.Certificate, error) {
	certPath := filepath.Join(dir, "registry-client.crt")
	keyPath := filepath.Join(dir, "registry-client.key")
	if cert, fresh := loadFresh(certPath, keyPath); fresh {
		return cert, nil
	}
	unlock, err := lockIdentity(ctx, dir)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer unlock()
	// Whoever held the lock may have just renewed it, and one leaf per renewal
	// window is the point of taking the lock at all.
	if cert, fresh := loadFresh(certPath, keyPath); fresh {
		return cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	uri, err := url.Parse(identity.RegistryClientURI())
	if err != nil {
		return tls.Certificate{}, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: identity.RegistryClientID},
		URIs:    []*url.URL{uri},
	}, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	signed, err := signer.SignCSR(ctx, csrPEM, identity.RegistryClientURI(), "720h")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("issue registry client leaf: %w", err)
	}
	bundle := certfile.BundlePEM(signed.Certificate, signed.CAChain)
	if err := certfile.AtomicReplace(certPath, keyPath, bundle, keyPEM); err != nil {
		return tls.Certificate{}, err
	}
	return certfile.LoadPair(certPath, keyPath)
}

// loadFresh returns the stored identity when it is a usable pair that is not
// yet inside its renewal window.
func loadFresh(certPath, keyPath string) (tls.Certificate, bool) {
	cert, err := certfile.LoadPair(certPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || certfile.NeedsRenew(leaf, time.Now(), certfile.DefaultWindow) {
		return tls.Certificate{}, false
	}
	return cert, true
}

// lockPoll is how often a contended identity lock is retried. A renewal holds
// it for one authority round trip, so this is short enough that a waiting
// handshake takes the fresh certificate promptly and long enough to cost
// nothing while it waits.
const lockPoll = 25 * time.Millisecond

// lockIdentity takes the exclusive advisory lock that serializes issuance for
// one identity directory. It waits for a holder rather than failing, because a
// handshake wants the renewed certificate and not an error, but it waits on the
// caller's context instead of inside the kernel: an interrupted artifact
// command must return when it is cancelled, not when another process finishes
// renewing. The wait is bounded from both sides — the holder's own issuance is
// bounded by the authority client's timeout, and the kernel releases the lock
// if a holder dies — so it cannot wedge either way.
func lockIdentity(ctx context.Context, dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, "registry-client.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock the registry client identity in %s: %w", dir, err)
	}
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
				file.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			file.Close()
			return nil, fmt.Errorf("lock the registry client identity in %s: %w", dir, err)
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, fmt.Errorf("lock the registry client identity in %s: %w", dir, ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}

// Client streams blobs to and from one target's artifact store listener.
type Client struct {
	base string
	http *http.Client
}

// NewClient dials address (host:port) with the Nostreka CA bundle at caFile
// as the trust root. getCert supplies the registry client leaf per handshake,
// so a long-running caller picks up renewals without restarting.
func NewClient(address, caFile string, getCert func() (tls.Certificate, error)) (*Client, error) {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("blob: %s contained no certificates", caFile)
	}
	// Every wait a wedged listener can impose is bounded, but the client has no
	// total timeout: an artifact stream is arbitrarily large, and any deadline
	// wide enough for one would be no bound at all. Callers cancel the context.
	// The response-header wait starts only after the whole request body is
	// written, so it has to cover the store's verify-and-commit of a multi-GiB
	// upload; a generous bound still turns a wedged listener into an error.
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: instance.Current().TLSServerName,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				cert, err := getCert()
				if err != nil {
					return nil, err
				}
				return &cert, nil
			},
		},
	}
	return &Client{base: "https://" + address, http: &http.Client{Transport: transport}}, nil
}

func (c *Client) url(digest string) string { return c.base + "/blob/v1/blobs/" + digest }

// Has reports whether the store already holds the digest.
func (c *Client) Has(ctx context.Context, digest string) (bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, c.url(digest), nil)
	if err != nil {
		return false, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return false, err
	}
	defer drain(response)
	switch response.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("blob store answered HTTP %d", response.StatusCode)
	}
}

// Put streams one blob into the store, which verifies the digest itself.
func (c *Client) Put(ctx context.Context, digest string, size int64, body io.Reader) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(digest), body)
	if err != nil {
		return err
	}
	request.ContentLength = size
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer drain(response)
	if response.StatusCode == http.StatusConflict {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("%w: %s", ErrDigestMismatch, string(message))
	}
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return fmt.Errorf("blob store answered HTTP %d", response.StatusCode)
	}
	return nil
}

// Open streams one blob out of the store.
func (c *Client) Open(ctx context.Context, digest string) (io.ReadCloser, int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(digest), nil)
	if err != nil {
		return nil, 0, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, 0, err
	}
	if response.StatusCode == http.StatusNotFound {
		drain(response)
		return nil, 0, os.ErrNotExist
	}
	if response.StatusCode != http.StatusOK {
		drain(response)
		return nil, 0, fmt.Errorf("blob store answered HTTP %d", response.StatusCode)
	}
	return response.Body, response.ContentLength, nil
}

// Delete removes one blob; a missing blob is success.
func (c *Client) Delete(ctx context.Context, digest string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url(digest), nil)
	if err != nil {
		return err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer drain(response)
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusNotFound {
		return fmt.Errorf("blob store answered HTTP %d", response.StatusCode)
	}
	return nil
}

func drain(response *http.Response) {
	io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
}
