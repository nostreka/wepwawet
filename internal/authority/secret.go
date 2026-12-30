package authority

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
)

// ErrAbsent reports that a logical secret identity has no live generation.
var ErrAbsent = errors.New("authority: secret has no live generation")

// ErrConflict reports that adoption cannot proceed because the identity already
// holds a different value. The error text is value-free.
var ErrConflict = errors.New("authority: secret already has a different generation")

// passwordField is the single field of a generated scalar password. The
// consumer never chooses a backend layout.
const passwordField = "password"

// SecretPath is the deterministic authority location of one concrete instance
// of a deployment-owned secret. `deployment/<deployment>/<secret>` is the
// logical identity; unit is empty for a deployment-scoped instance. Wepwawet
// derives this location and keeps no second map of arbitrary OpenBao paths.
func SecretPath(deployment, secret, unit string) string {
	if unit == "" {
		return "wepwawet/deployments/" + deployment + "/secrets/" + secret
	}
	return "wepwawet/deployments/" + deployment + "/units/" + unit + "/secrets/" + secret
}

// GlobalSecretPath is the deterministic authority location of a platform-owned
// secret. `global/<secret>` is the logical identity; it is not a deployment
// resource and does not take a unit selector.
func GlobalSecretPath(secret string) string {
	return "wepwawet/global/" + secret
}

// SystemKeyPath is the platform-held RSA private key for one deployment's
// OIDC issuer System user. It is not a declared secret and never appears
// in a runtime document.
func SystemKeyPath(deployment string) string {
	return "wepwawet/deployments/" + deployment + "/oidc-system"
}

// Generation is the value-free result of creating or rotating a value.
type Generation struct {
	Version int
	Created bool
}

// EnsureGenerated returns the current generation of a generated password,
// creating one only when the identity has no live value. Ordinary
// reconciliation therefore never replaces an existing value.
func (c *Client) EnsureGenerated(ctx context.Context, path string) (Generation, error) {
	version, err := c.currentVersion(ctx, path)
	switch {
	case err == nil:
		return Generation{Version: version}, nil
	case !errors.Is(err, ErrAbsent):
		return Generation{}, err
	}
	value, err := newPassword()
	if err != nil {
		return Generation{}, err
	}
	// cas=0 writes only when no live version exists, so a concurrent creation
	// fails here instead of overwriting the winner's value.
	version, err = c.writeGeneration(ctx, path, value, 0)
	if err != nil {
		return Generation{}, err
	}
	return Generation{Version: version, Created: true}, nil
}

// Adopt writes value as the first generation of path when the identity has no
// live generation. A same-value retry is a no-op; a different value is a
// conflict. Adoption never rotates or overwrites, and the value is never logged.
func (c *Client) Adopt(ctx context.Context, path, value string) (Generation, error) {
	if value == "" {
		return Generation{}, errors.New("authority: adopted value must not be empty")
	}
	version, existing, err := c.currentValue(ctx, path)
	switch {
	case err == nil:
		if existing == value {
			return Generation{Version: version}, nil
		}
		return Generation{}, ErrConflict
	case !errors.Is(err, ErrAbsent):
		return Generation{}, err
	}
	// cas=0 creates only when absent. On write failure, re-read: the same value
	// means an ambiguous success or concurrent identical adopt; a different
	// value means another writer won.
	version, err = c.writeGeneration(ctx, path, value, 0)
	if err != nil {
		gotVersion, gotValue, rerr := c.currentValue(ctx, path)
		switch {
		case rerr != nil:
			return Generation{}, err
		case gotValue == value:
			return Generation{Version: gotVersion}, nil
		default:
			return Generation{}, ErrConflict
		}
	}
	return Generation{Version: version, Created: true}, nil
}

// AdoptGeneration keeps both values inside the authority adapter. A retry
// after a lost response must find the same first generation at destination.
func (c *Client) AdoptGeneration(ctx context.Context, source, destination string, expected int) error {
	version, value, err := c.currentValue(ctx, source)
	if err != nil {
		return err
	}
	if version != expected {
		return fmt.Errorf("source generation is %d, expected %d", version, expected)
	}
	adopted, err := c.Adopt(ctx, destination, value)
	if err != nil {
		return err
	}
	if adopted.Version != 1 {
		return ErrConflict
	}
	return nil
}

// ReadValue returns the current scalar at path for an internal protocol adapter.
// Callers must not log, persist or return the value.
func (c *Client) ReadValue(ctx context.Context, path string) (string, error) {
	_, value, err := c.currentValue(ctx, path)
	return value, err
}

// RotateGenerated writes the next generation of an existing value. It requires
// the caller's observed generation, so two rotations cannot interleave.
func (c *Client) RotateGenerated(ctx context.Context, path string, from int) (int, error) {
	if from <= 0 {
		return 0, fmt.Errorf("authority: rotation needs the current generation of %s", path)
	}
	value, err := newPassword()
	if err != nil {
		return 0, err
	}
	return c.writeGeneration(ctx, path, value, from)
}

// RotateValue writes value as the next generation of an existing secret. It is
// the rotation path for a credential Wepwawet does not mint, such as the
// platform registry pull token. The value is never logged.
func (c *Client) RotateValue(ctx context.Context, path, value string, from int) (int, error) {
	if from <= 0 {
		return 0, fmt.Errorf("authority: rotation needs the current generation of %s", path)
	}
	if value == "" {
		return 0, errors.New("authority: rotated value must not be empty")
	}
	return c.writeGeneration(ctx, path, value, from)
}

// EnsureRotated writes value as the generation after from, or recognizes that
// an interrupted rotation already wrote it: a live generation newer than from
// that carries exactly value is returned as it stands, because writing the
// same credential again would strand the earlier copy as readable history that
// no record names. A newer generation carrying anything else belongs to
// another writer and refuses. The value is never logged.
func (c *Client) EnsureRotated(ctx context.Context, path, value string, from int) (int, error) {
	if from <= 0 {
		return 0, fmt.Errorf("authority: rotation needs the current generation of %s", path)
	}
	if value == "" {
		return 0, errors.New("authority: rotated value must not be empty")
	}
	current, existing, err := c.currentValue(ctx, path)
	if err != nil {
		return 0, err
	}
	switch {
	case current == from:
		return c.writeGeneration(ctx, path, value, from)
	case current > from && existing == value:
		return current, nil
	}
	return 0, fmt.Errorf("authority: %s is at generation %d, which is neither generation %d "+
		"nor a generation holding the value rotated after it", path, current, from)
}

// ReadGeneration returns the value of one exact generation. It is called only
// while answering an enrolled target's authenticated poll.
func (c *Client) ReadGeneration(ctx context.Context, path string, version int) (string, error) {
	var payload struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	endpoint := fmt.Sprintf("kv/data/%s?version=%d", path, version)
	if err := c.call(ctx, http.MethodGet, endpoint, nil, &payload); err != nil {
		return "", err
	}
	value := payload.Data.Data[passwordField]
	if value == "" {
		return "", fmt.Errorf("authority: %s has no generation %d", path, version)
	}
	return value, nil
}

// DestroyGenerated permanently removes every version and metadata of one
// generated secret. Repeating an already completed purge succeeds.
func (c *Client) DestroyGenerated(ctx context.Context, path string) error {
	err := c.call(ctx, http.MethodDelete, "kv/metadata/"+path, nil, nil)
	if errors.Is(err, ErrPathNotFound) {
		return nil
	}
	return err
}

// CurrentVersion returns the live generation of path without exposing the value.
// Rotation resume uses it to observe whether a planned from→to already landed.
func (c *Client) CurrentVersion(ctx context.Context, path string) (int, error) {
	return c.currentVersion(ctx, path)
}

func (c *Client) currentVersion(ctx context.Context, path string) (int, error) {
	version, _, err := c.currentValue(ctx, path)
	return version, err
}

// currentValue returns the live generation and its password field. Callers that
// compare values must not log or persist the returned string.
func (c *Client) currentValue(ctx context.Context, path string) (int, string, error) {
	var payload struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodGet, "kv/data/"+path, nil, &payload)
	if errors.Is(err, ErrPathNotFound) {
		return 0, "", ErrAbsent
	}
	if err != nil {
		return 0, "", err
	}
	value := payload.Data.Data[passwordField]
	if value == "" || payload.Data.Metadata.Version == 0 {
		return 0, "", ErrAbsent
	}
	return payload.Data.Metadata.Version, value, nil
}

func (c *Client) writeGeneration(ctx context.Context, path, value string, cas int) (int, error) {
	var payload struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	body := map[string]any{
		"data":    map[string]string{passwordField: value},
		"options": map[string]any{"cas": cas},
	}
	if err := c.call(ctx, http.MethodPost, "kv/data/"+path, body, &payload); err != nil {
		return 0, err
	}
	if payload.Data.Version == 0 {
		return 0, fmt.Errorf("authority: write to %s returned no generation", path)
	}
	return payload.Data.Version, nil
}

// newPassword returns a generated scalar password. The alphabet is base64url
// without padding so the value needs no escaping in any supported sink.
func newPassword() (string, error) {
	raw := make([]byte, 30)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
