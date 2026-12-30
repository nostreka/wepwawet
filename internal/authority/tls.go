package authority

import (
	"crypto/x509"
	"fmt"
)

// ServerTrustPool is the root pool for HTTPS to a public authority endpoint
// such as bao.example.net. It starts from the system pool and appends
// extraPEM. A malformed extra CA is refused rather than ignored.
func ServerTrustPool(extraPEM []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("authority: system cert pool: %w", err)
	}
	return mergeServerTrustPool(pool, extraPEM)
}

func mergeServerTrustPool(base *x509.CertPool, extraPEM []byte) (*x509.CertPool, error) {
	if base == nil {
		return nil, fmt.Errorf("authority: system cert pool unavailable")
	}
	if !base.AppendCertsFromPEM(extraPEM) {
		return nil, fmt.Errorf("authority: CA contained no certificates")
	}
	return base, nil
}
