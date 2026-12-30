package recovery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/youmark/pkcs8"
)

// Synthetic material is structurally valid, generated on the spot and worth
// nothing: it exercises every validator, the sealing path and the candidate
// lifecycle without a real secret ever entering the build or a test. Every
// item produced from it is labelled synthetic all the way to the manifest.

func syntheticRootCA() (map[string][]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Country: []string{"PL"}, Organization: []string{"Nostreka"}, CommonName: "Synthetic Recovery Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	passphrase := randomToken(32)
	encrypted, err := pkcs8.MarshalPrivateKey(key, []byte(passphrase), nil)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"certificate.pem":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"encrypted-key.pem": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: encrypted}),
		"passphrase":        []byte(passphrase + "\n"),
	}, nil
}

func syntheticOpenBaoToken() (map[string][]byte, error) {
	return map[string][]byte{
		"token":    []byte("hvs.SYNTHETIC" + randomToken(24) + "\n"),
		"accessor": []byte("synthetic-" + randomToken(12) + "\n"),
	}, nil
}

func syntheticRecoveryShare() (map[string][]byte, error) {
	share := make([]byte, 33)
	if _, err := rand.Read(share); err != nil {
		return nil, err
	}
	return map[string][]byte{"share": []byte(base64.StdEncoding.EncodeToString(share) + "\n")}, nil
}

func syntheticServiceAccount() (map[string][]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	id := randomToken(8)
	body, err := json.MarshalIndent(serviceAccountKey{
		Type: "service_account", ProjectID: "synthetic-project",
		PrivateKeyID: hex.EncodeToString([]byte(id)),
		PrivateKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		ClientEmail:  "synthetic-" + id + "@synthetic-project.iam.gserviceaccount.com",
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"credential.json": append(body, '\n')}, nil
}

func randomToken(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)[:n]
}
