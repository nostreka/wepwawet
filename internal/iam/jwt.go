package iam

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// SystemJWT is a ZITADEL SystemAPIUsers assertion. iss and sub are the
// configured user id; aud is the instance ExternalDomain URL, never the
// management-listener address.
func SystemJWT(userID, audience string, key *rsa.PrivateKey, now time.Time) (string, error) {
	if err := ValidSystemUser(userID); err != nil {
		return "", err
	}
	if audience == "" {
		return "", fmt.Errorf("system jwt needs an audience")
	}
	if key == nil {
		return "", fmt.Errorf("system jwt needs a private key")
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	iat := now.UTC().Unix()
	payload, err := json.Marshal(map[string]any{
		"iss": userID,
		"sub": userID,
		"aud": audience,
		"iat": iat,
		"exp": iat + 3600,
	})
	if err != nil {
		return "", err
	}
	signing := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

// ParseSystemKey accepts a PKCS#8 or PKCS#1 PEM RSA private key.
func ParseSystemKey(material string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(material)))
	if block == nil {
		return nil, fmt.Errorf("system key must be a PEM RSA private key")
	}
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("system key must be a PEM RSA private key")
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("system key must be a PEM RSA private key")
		}
		return key, nil
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("system key must be a PEM RSA private key")
		}
		return key, nil
	default:
		return nil, fmt.Errorf("system key must be a PEM RSA private key")
	}
}

// ValidSystemUser accepts the ZITADEL SystemAPIUsers id: no capital letters.
func ValidSystemUser(id string) error {
	if id == "" {
		return fmt.Errorf("system user id is empty")
	}
	for _, r := range id {
		if unicode.IsUpper(r) {
			return fmt.Errorf("system user id %q must be lowercase", id)
		}
	}
	return nil
}

func b64(raw []byte) string {
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString(raw), "=")
}
