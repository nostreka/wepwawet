package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// Live verification proves every real recovery input against the authority
// it belongs to before it is sealed or printed. It works one input at a time:
//
//   - `preflight` runs before fundamental material is entered. It proves the
//     sheet's repository access and checks that every authority the named
//     materials will be proved against exists, so a missing prerequisite
//     stops the ceremony before any material is typed: real material can be
//     neither prepared nor sealed without a passing preflight that named it.
//     The identity and the sheet inputs themselves are not gated.
//   - `material seal` proves the one material being sealed.
//   - `sheet render` proves the exact sheet reads the candidate back, and
//     refuses a candidate the preflight did not cover.
//
// A bad input therefore only ever means re-entering that input; carried
// envelopes are never opened. Synthetic material proves nothing and is not
// verified. Every value stays in this process or the memory-backed
// workspace; nothing reaches an argument, the environment or a log.

// PreflightFormat versions the preflight record.
const PreflightFormat = "wepwawet-recovery-preflight/1"

// PreflightOptions names what one ceremony enters.
type PreflightOptions struct {
	// Materials are the fundamental materials this ceremony enters; every
	// other envelope is carried unchanged from the imported sealed set.
	Materials []string
	// OpenBao is the authority's https address. Required when an OpenBao
	// material is named.
	OpenBao string
	// OpenBaoToken is an ordinary operator token allowed to coordinate root
	// generation. Required when the recovery share is named; it stays in the
	// workspace for the share proof and dies with the VM.
	OpenBaoToken string
}

// preflightRecord is what a passing preflight leaves for the ceremony's
// later steps. Nothing in it is secret.
type preflightRecord struct {
	Format    string   `json:"format"`
	At        string   `json:"at"`
	Materials []string `json:"materials"`
	OpenBao   string   `json:"openbao,omitempty"`
	// SealedSet is the digest of the imported sealed set the preflight
	// checked; every envelope not entered is carried from exactly it.
	SealedSet string `json:"sealed_set,omitempty"`
}

// httpClient reaches OpenBao and Google. Tests replace it.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// Preflight checks, before any fundamental material is entered, everything the
// named materials will be proved against. It reports every failed check at
// once and records a pass only when all of them succeed.
func (w *Workspace) Preflight(opts PreflightOptions, now time.Time, out io.Writer) error {
	if err := w.finishRootGeneration(); err != nil {
		return err
	}
	// An older pass must not outlive a preflight that no longer passes.
	if err := removeAll(w.path(dirVerify)); err != nil {
		return err
	}
	named := map[string]bool{}
	for _, name := range opts.Materials {
		if _, err := MaterialTypeByName(name); err != nil {
			return err
		}
		if named[name] {
			return fmt.Errorf("%s is named twice", name)
		}
		named[name] = true
	}
	inputs, err := w.sheetInputs()
	if err != nil {
		return fmt.Errorf("the sheet inputs are proved first; prepare and complete them: %w", err)
	}
	base, baseErr := w.readBaseSet()
	if baseErr != nil && len(named) < len(MaterialTypes) {
		return fmt.Errorf("the materials this ceremony does not enter are carried from the current sealed set; import it first (%v)", baseErr)
	}
	needBao := named["openbao-root-token"] || named["openbao-recovery-share"]
	var bao openBao
	if needBao {
		if bao, err = newOpenBao(opts.OpenBao); err != nil {
			return fmt.Errorf("the OpenBao materials are proved against the authority: %w", err)
		}
		if named["openbao-recovery-share"] && strings.TrimSpace(opts.OpenBaoToken) == "" {
			return errors.New("the recovery-share proof needs an OpenBao operator token")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var failures []error
	check := func(subject, summary string, err error) {
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", subject, err))
			return
		}
		fmt.Fprintf(out, "preflight %s %s\n", subject, summary)
	}
	digest := ""
	if baseErr == nil {
		digest = base.digest
	}
	for _, repo := range sheetRepositories(inputs) {
		summary, err := w.readRootOfTrust(ctx, repo, inputs.KopiaPassphrase, digest)
		check("destination="+repo.Destination, summary, err)
	}
	if needBao {
		summary, err := preflightOpenBao(ctx, bao, named["openbao-recovery-share"], strings.TrimSpace(opts.OpenBaoToken))
		check("openbao="+bao.addr, summary, err)
	}
	if named["gcp-kms-runtime"] || named["gcp-kms-break-glass"] {
		if !cryptoKeyRE.MatchString(inputs.GCPKMS.CryptoKey) {
			check("gcp", "", errors.New("the sheet names no KMS CryptoKey (projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>); the GCP credentials are proved against it"))
		}
	}
	for _, typ := range MaterialTypes {
		if strings.HasPrefix(typ.Name, "gcp-kms-") && !named[typ.Name] {
			summary, err := preflightCarriedCredential(ctx, base, typ.Envelope)
			check("material="+typ.Name, summary, err)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("preflight failed; enter no fundamental material until it passes:\n%w", errors.Join(failures...))
	}

	if _, err := w.ensureDir(dirVerify); err != nil {
		return err
	}
	record := preflightRecord{Format: PreflightFormat, At: now.UTC().Format(time.RFC3339), Materials: opts.Materials, SealedSet: digest}
	if needBao {
		record.OpenBao = bao.addr
	}
	if named["openbao-recovery-share"] {
		if err := os.WriteFile(w.path(dirVerify, fileOpenBaoToken), []byte(strings.TrimSpace(opts.OpenBaoToken)+"\n"), 0o600); err != nil {
			return err
		}
	}
	body, _ := json.MarshalIndent(record, "", "  ")
	if err := os.WriteFile(w.path(dirVerify, filePreflight), append(body, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "preflight passed materials=%s\n", strings.Join(opts.Materials, ","))
	return nil
}

// loadPreflight returns the passing preflight. No step proceeds on it while
// a share proof's outcome is unresolved.
func (w *Workspace) loadPreflight() (preflightRecord, error) {
	var record preflightRecord
	if err := w.finishRootGeneration(); err != nil {
		return record, err
	}
	body, err := os.ReadFile(w.path(dirVerify, filePreflight))
	if err != nil {
		if os.IsNotExist(err) {
			return record, errors.New("no preflight has passed in this session; run `wepwawet recovery preflight [--openbao <url>] <material>...` before entering real material")
		}
		return record, err
	}
	if err := json.Unmarshal(body, &record); err != nil || record.Format != PreflightFormat {
		return record, errors.New("the preflight record is unusable; run preflight again")
	}
	return record, nil
}

// preflightFor returns the passing preflight that named one material: real
// material is entered only once everything it is proved against is known to
// exist.
func (w *Workspace) preflightFor(name string) (preflightRecord, error) {
	record, err := w.loadPreflight()
	if err != nil {
		return record, err
	}
	if !slices.Contains(record.Materials, name) {
		return record, fmt.Errorf("the preflight did not name %s; run it again naming every material this ceremony enters", name)
	}
	return record, nil
}

// verifyLive proves one real material against its authority before it is
// sealed.
func (w *Workspace) verifyLive(typ MaterialType, files map[string][]byte, metadata map[string]string) error {
	record, err := w.preflightFor(typ.Name)
	if err != nil {
		return err
	}
	if typ.verify == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	return typ.verify(ctx, w, record, files, metadata)
}

// verifySheet proves the exact sheet before it is rendered for a real
// candidate. No share proof's outcome may be unresolved; every envelope must
// have been proved in this ceremony or carried from the sealed set a passing
// preflight checked without being named in it; the KMS key the sheet prints
// must be the one its credentials were proved against; and its repository
// access must read the candidate's sealed manifest back from both
// destinations.
func (w *Workspace) verifySheet(inputs SheetInputs, candidate Candidate) error {
	record, err := w.loadPreflight()
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(w.path(dirCandidate, fileManifest))
	if err != nil {
		return err
	}
	var set target.RootOfTrustManifest
	if err := json.Unmarshal(manifest, &set); err != nil {
		return errors.New("the candidate manifest is unusable")
	}
	base, baseErr := w.readBaseSet()
	if (baseErr == nil && base.digest != record.SealedSet) || (baseErr != nil && record.SealedSet != "") {
		return errors.New("the imported sealed set is not the one the preflight checked; run preflight again")
	}
	for _, item := range set.Items {
		var sealed target.RootOfTrustItem
		if body, err := os.ReadFile(w.path(dirEnvelopes, item.Name+".json")); err == nil &&
			json.Unmarshal(body, &sealed) == nil && sealed.SHA256 == item.SHA256 {
			continue
		}
		carried, ok := base.item(item.Name)
		if baseErr != nil || !ok || carried.SHA256 != item.SHA256 {
			return fmt.Errorf("%s was neither sealed in this ceremony nor carried from the sealed set the preflight checked", item.Name)
		}
		if slices.Contains(record.Materials, item.Type) {
			return fmt.Errorf("the preflight named %s, but the candidate carries it unchanged, so it was never checked as carried; run preflight again without it", item.Type)
		}
	}
	for _, item := range set.Items {
		if key := item.Metadata["crypto_key"]; key != "" && key != inputs.GCPKMS.CryptoKey {
			return fmt.Errorf("the sheet prints KMS key %s, but %s was proved against %s", inputs.GCPKMS.CryptoKey, item.Name, key)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, repo := range sheetRepositories(inputs) {
		if _, err := w.readRootOfTrust(ctx, repo, inputs.KopiaPassphrase, candidate.RootOfTrustSHA256); err != nil {
			return fmt.Errorf("the sheet does not read this candidate back from %s (publish it and read it back on the control plane first): %w", repo.Destination, err)
		}
	}
	return nil
}

func bounded(message string) string {
	message = strings.TrimSpace(message)
	if len(message) > 300 {
		return message[:300] + "..."
	}
	return message
}
