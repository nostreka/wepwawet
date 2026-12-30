// Package token issues and verifies the static bearer tokens that bind repository
// CI to exactly one registered repository.
package token

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Prefix marks a Wepwawet repository token. A token is "wpw_<id>_<secret>":
// the id selects one repository row, the secret is verified against its argon2id
// verifier.
const Prefix = "wpw"

// EnrollPrefix marks a one-use target enrollment token: "wpe_<id>_<secret>".
const EnrollPrefix = "wpe"

const (
	idBytes     = 10
	secretBytes = 32

	argonTime    = 2
	argonMemory  = 64 * 1024
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Token is a freshly issued credential. The value exists only long enough to be
// written to the authority and to the forge job secret.
type Token struct {
	ID       string
	Value    string
	Verifier string
}

// New issues a repository token and its argon2id verifier.
func New() (Token, error) {
	return issue(Prefix)
}

// FromValue reconstructs the id and a fresh verifier for an issued repository
// token read back from the authority. It lets an interrupted rotation resume
// without storing the value in SQLite or minting another credential.
func FromValue(value string) (Token, error) {
	id, secret, ok := Split(value)
	if !ok {
		return Token{}, errors.New("invalid repository token")
	}
	verifier, err := hash(secret)
	if err != nil {
		return Token{}, err
	}
	return Token{ID: id, Verifier: verifier}, nil
}

// NewEnrollment issues a one-use enrollment token and its argon2id verifier.
func NewEnrollment() (Token, error) {
	return issue(EnrollPrefix)
}

func issue(prefix string) (Token, error) {
	id := make([]byte, idBytes)
	if _, err := rand.Read(id); err != nil {
		return Token{}, err
	}
	secret := make([]byte, secretBytes)
	if _, err := rand.Read(secret); err != nil {
		return Token{}, err
	}
	encodedID := strings.ToLower(idEncoding.EncodeToString(id))
	encodedSecret := base64.RawURLEncoding.EncodeToString(secret)
	verifier, err := hash(encodedSecret)
	if err != nil {
		return Token{}, err
	}
	return Token{
		ID:       encodedID,
		Value:    fmt.Sprintf("%s_%s_%s", prefix, encodedID, encodedSecret),
		Verifier: verifier,
	}, nil
}

// Split returns the repository-selecting id and the secret of a presented token.
func Split(value string) (id, secret string, ok bool) {
	return splitPrefix(value, Prefix)
}

// SplitEnrollment returns the enrollment-token id and secret.
func SplitEnrollment(value string) (id, secret string, ok bool) {
	return splitPrefix(value, EnrollPrefix)
}

func splitPrefix(value, prefix string) (id, secret string, ok bool) {
	// The secret is base64url and may itself contain "_", so the split is bounded.
	parts := strings.SplitN(value, "_", 3)
	if len(parts) != 3 || parts[0] != prefix || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// Verify reports whether secret matches the stored verifier. The comparison is
// constant time and a malformed verifier never verifies.
func Verify(verifier, secret string) bool {
	fields := strings.Split(verifier, "$")
	if len(fields) != 6 || fields[0] != "" || fields[1] != "argon2id" || fields[2] != "v=19" {
		return false
	}
	var memory uint32
	var time uint32
	var threads uint8
	if _, err := fmt.Sscanf(fields[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(fields[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(fields[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(secret), salt, time, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func hash(secret string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(secret), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}
