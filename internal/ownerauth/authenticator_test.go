package ownerauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
)

// authenticator is a software passkey: one P-256 key that produces the exact
// attestation and assertion bytes a browser would post. It exists so the tests
// exercise the real library verification rather than a stub of it.
type authenticator struct {
	key     *ecdsa.PrivateKey
	id      []byte
	rpID    string
	origin  string
	counter uint32
}

func newAuthenticator(t *testing.T, rpID, origin string) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("credential id: %v", err)
	}
	return &authenticator{key: key, id: id, rpID: rpID, origin: origin}
}

// ceremonyOptions is the part of a begin response the authenticator needs.
type ceremonyOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

func parseOptions(t *testing.T, body []byte) ceremonyOptions {
	t.Helper()
	var options ceremonyOptions
	if err := json.Unmarshal(body, &options); err != nil {
		t.Fatalf("ceremony options: %v (%s)", err, body)
	}
	if options.PublicKey.Challenge == "" {
		t.Fatalf("ceremony options carry no challenge: %s", body)
	}
	return options
}

// create returns the credential JSON a browser posts to finish registration.
func (a *authenticator) create(t *testing.T, challenge string) json.RawMessage {
	t.Helper()
	clientData := a.clientData("webauthn.create", challenge, a.origin)
	authData := a.authenticatorData(true)
	return a.credential(map[string]any{
		"clientDataJSON":    b64(clientData),
		"attestationObject": b64(attestationObject(authData)),
		"transports":        []string{"internal"},
	})
}

// assert returns the credential JSON a browser posts to finish a login, at the
// origin given so a test can present one collected somewhere else.
func (a *authenticator) assert(t *testing.T, challenge, origin string, handle []byte) json.RawMessage {
	t.Helper()
	a.counter++
	clientData := a.clientData("webauthn.get", challenge, origin)
	authData := a.authenticatorData(false)
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, signed[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	return a.credential(map[string]any{
		"clientDataJSON":    b64(clientData),
		"authenticatorData": b64(authData),
		"signature":         b64(signature),
		"userHandle":        b64(handle),
	})
}

func (a *authenticator) credential(response map[string]any) json.RawMessage {
	body, err := json.Marshal(map[string]any{
		"id":                     b64(a.id),
		"rawId":                  b64(a.id),
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               response,
	})
	if err != nil {
		panic(err)
	}
	return body
}

func (a *authenticator) clientData(ceremony, challenge, origin string) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":false}`,
		ceremony, challenge, origin))
}

// authenticatorData is the signed statement about this ceremony: the relying
// party it was collected for, the flags, the counter and, for a registration,
// the new credential and its public key.
func (a *authenticator) authenticatorData(attested bool) []byte {
	hash := sha256.Sum256([]byte(a.rpID))
	flags := byte(0x05) // user present, user verified
	if attested {
		flags |= 0x40
	}
	data := append([]byte{}, hash[:]...)
	data = append(data, flags)
	data = binary.BigEndian.AppendUint32(data, a.counter)
	if !attested {
		return data
	}
	data = append(data, make([]byte, 16)...) // AAGUID
	data = binary.BigEndian.AppendUint16(data, uint16(len(a.id)))
	data = append(data, a.id...)
	return append(data, coseKey(&a.key.PublicKey)...)
}

// attestationObject wraps authenticator data in the "none" attestation the
// platform authenticators a passkey deployment uses actually send.
func attestationObject(authData []byte) []byte {
	object := []byte{0xa3}
	object = append(object, cborText("fmt")...)
	object = append(object, cborText("none")...)
	object = append(object, cborText("attStmt")...)
	object = append(object, 0xa0)
	object = append(object, cborText("authData")...)
	return append(object, cborBytes(authData)...)
}

// coseKey encodes the public key as the COSE_Key an ES256 credential carries.
func coseKey(public *ecdsa.PublicKey) []byte {
	key := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	key = append(key, cborBytes(public.X.FillBytes(make([]byte, 32)))...)
	key = append(key, 0x22)
	return append(key, cborBytes(public.Y.FillBytes(make([]byte, 32)))...)
}

func cborText(value string) []byte {
	return append([]byte{0x60 | byte(len(value))}, value...)
}

func cborBytes(value []byte) []byte {
	switch {
	case len(value) < 24:
		return append([]byte{0x40 | byte(len(value))}, value...)
	case len(value) < 256:
		return append([]byte{0x58, byte(len(value))}, value...)
	default:
		return append([]byte{0x59, byte(len(value) >> 8), byte(len(value))}, value...)
	}
}

func b64(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

func unb64(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("decode %q: %v", value, err)
	}
	return raw
}
