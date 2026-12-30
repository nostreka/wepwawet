package recovery

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"

	"github.com/nostreka/wepwawet/internal/target"
)

// ageHeader is the first line of every age file. It is what the export
// boundary checks: a file that does not start with it is not ciphertext.
const ageHeader = "age-encryption.org/v1\n"

// An envelope's plaintext is a plain tar archive of the typed files, so
// during a disaster `age -d -i <identity> x.age | tar -x` opens it with
// nothing but the two tools on the image.

func packMaterial(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range sortedNames(files) {
		header := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(files[name])), ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unpackMaterial(body []byte) (map[string][]byte, error) {
	files := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(body))
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[header.Name] = content
	}
}

// SealMaterial validates one prepared material, proves real material against
// its live authority, seals it to the loaded identity's recipient, opens the
// envelope again with that identity and re-validates what came out, destroys
// the plaintext and records the opaque item. The item joins the next
// candidate build. A refusal leaves the plaintext in place for correction.
func (w *Workspace) SealMaterial(name string) (target.RootOfTrustItem, error) {
	typ, err := MaterialTypeByName(name)
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	identity, err := w.LoadIdentity()
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	dir := w.path(dirMaterial, name)
	files, synthetic, err := readMaterial(typ, dir)
	if err != nil {
		return target.RootOfTrustItem{}, fmt.Errorf("refusing to seal %s: %w", name, err)
	}
	metadata, err := typ.validate(files)
	if err != nil {
		return target.RootOfTrustItem{}, fmt.Errorf("refusing to seal %s: %w", name, err)
	}
	if !synthetic {
		if err := w.verifyLive(typ, files, metadata); err != nil {
			return target.RootOfTrustItem{}, fmt.Errorf("refusing to seal %s: %w", name, err)
		}
	}
	plaintext, err := packMaterial(files)
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	var sealed bytes.Buffer
	writer, err := age.Encrypt(&sealed, identity.X25519Identity.Recipient())
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	if _, err := writer.Write(plaintext); err != nil {
		return target.RootOfTrustItem{}, err
	}
	if err := writer.Close(); err != nil {
		return target.RootOfTrustItem{}, err
	}
	// Test-open: the envelope must yield exactly the validated material.
	reopened, err := age.Decrypt(bytes.NewReader(sealed.Bytes()), identity.X25519Identity)
	if err != nil {
		return target.RootOfTrustItem{}, errors.New("the sealed envelope did not open with the session identity")
	}
	opened, err := io.ReadAll(reopened)
	if err != nil || !bytes.Equal(opened, plaintext) {
		return target.RootOfTrustItem{}, errors.New("the sealed envelope did not reproduce the material")
	}
	reFiles, err := unpackMaterial(opened)
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	if _, err := typ.validate(reFiles); err != nil {
		return target.RootOfTrustItem{}, fmt.Errorf("the reopened envelope failed validation: %w", err)
	}
	if synthetic {
		metadata["synthetic"] = "true"
	}
	sum := sha256.Sum256(sealed.Bytes())
	item := target.RootOfTrustItem{
		Name: typ.Envelope, Type: typ.Type, SizeBytes: int64(sealed.Len()),
		SHA256: hex.EncodeToString(sum[:]), Metadata: metadata,
	}
	envelopes, err := w.ensureDir(dirEnvelopes)
	if err != nil {
		return target.RootOfTrustItem{}, err
	}
	if err := os.WriteFile(filepath.Join(envelopes, typ.Envelope), sealed.Bytes(), 0o600); err != nil {
		return target.RootOfTrustItem{}, err
	}
	record, _ := json.MarshalIndent(item, "", "  ")
	if err := os.WriteFile(filepath.Join(envelopes, typ.Envelope+".json"), append(record, '\n'), 0o600); err != nil {
		return target.RootOfTrustItem{}, err
	}
	if err := removeAll(dir); err != nil {
		return target.RootOfTrustItem{}, fmt.Errorf("the plaintext material could not be destroyed: %w", err)
	}
	return item, nil
}

// DiscardMaterial destroys one prepared material without sealing it.
func (w *Workspace) DiscardMaterial(name string) error {
	if _, err := MaterialTypeByName(name); err != nil {
		return err
	}
	return removeAll(w.path(dirMaterial, name))
}

// isAgeFile reports whether a file begins with the age header.
func isAgeFile(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	head := make([]byte, len(ageHeader))
	if _, err := io.ReadFull(file, head); err != nil {
		return false
	}
	return string(head) == ageHeader
}
