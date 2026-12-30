package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/recovery"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const recoveryRootUsage = "usage: wepwawet recovery-root <candidate --candidate <dir> | status | activate --phrase <phrase> | discard | synthetic-readback>"

// runRecoveryRoot is the control plane's side of the physical recovery root
// ceremony: it registers the candidate a workbench exported, reports whether
// a generation carrying that candidate's sealed set has been read back from
// both repositories, and activates the candidate only through the phrase
// printed on its sheet.
func runRecoveryRoot(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(recoveryRootUsage)
	}
	switch args[0] {
	case "candidate":
		return runRecoveryRootCandidate(args[1:], stdout)
	case "status":
		return runRecoveryRootStatus(args[1:], stdout)
	case "activate":
		return runRecoveryRootActivate(args[1:], stdout)
	case "discard":
		return runRecoveryRootDiscard(args[1:], stdout)
	case "synthetic-readback":
		return runRecoveryRootSyntheticReadback(args[1:], stdout)
	default:
		return errors.New(recoveryRootUsage)
	}
}

// readCandidate proves an exported candidate directory: a complete sealed
// set beside a candidate description whose digest is the manifest's.
func readCandidate(dir string) (recovery.Candidate, target.RootOfTrustManifest, error) {
	manifest, err := target.ReadRootOfTrustSetWith(dir, []string{"candidate.json"})
	if err != nil {
		return recovery.Candidate{}, manifest, fmt.Errorf("%s is not an exported candidate: %w", dir, err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if err != nil {
		return recovery.Candidate{}, manifest, err
	}
	var candidate recovery.Candidate
	if err := json.Unmarshal(body, &candidate); err != nil {
		return recovery.Candidate{}, manifest, errors.New("candidate.json is unusable")
	}
	if err := candidate.Validate(); err != nil {
		return recovery.Candidate{}, manifest, err
	}
	digest, err := fileDigestHex(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return recovery.Candidate{}, manifest, err
	}
	if digest != candidate.RootOfTrustSHA256 || candidate.Recipient != manifest.Recipient || candidate.Synthetic != manifest.Synthetic {
		return recovery.Candidate{}, manifest, errors.New("candidate.json does not describe the manifest beside it")
	}
	return candidate, manifest, nil
}

func runRecoveryRootCandidate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-root candidate", flag.ContinueOnError)
	dir := flags.String("candidate", "", "directory exported with `wepwawet recovery export --type candidate`")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--candidate is required")
	}
	candidate, _, err := readCandidate(*dir)
	if err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	stored, err := database.RegisterRecoveryRoot(store.RecoveryRoot{
		Generation: candidate.Generation, RootOfTrustSHA256: candidate.RootOfTrustSHA256,
		Recipient: candidate.Recipient, Synthetic: candidate.Synthetic, ActivationPhrase: candidate.ActivationPhrase,
	}, time.Now())
	if err != nil {
		return err
	}
	state := "registered"
	if !stored {
		state = "resumed"
	}
	fmt.Fprintf(stdout, "candidate %s generation=%s root_of_trust=%s synthetic=%t\n", state,
		candidate.Generation, candidate.RootOfTrustSHA256, candidate.Synthetic)
	fmt.Fprintln(stdout, "next=install the sealed set on the seed target as root (recovery-seed sealed-material), let a recovery-seed point publish, read it back from both destinations, print the sheet, then activate with its phrase")
	return nil
}

func runRecoveryRootStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-root status", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if active, err := database.RecoveryRootByStatus(store.RecoveryRootActive); err == nil {
		fmt.Fprintf(stdout, "root_active generation=%s root_of_trust=%s synthetic=%t activated_at=%s\n",
			active.Generation, active.RootOfTrustSHA256, active.Synthetic, active.ActivatedAt)
	} else if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stdout, "root_active=none")
	} else {
		return err
	}
	candidate, err := database.RecoveryRootByStatus(store.RecoveryRootCandidate)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stdout, "root_candidate=none")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "root_candidate generation=%s root_of_trust=%s synthetic=%t registered_at=%s\n",
		candidate.Generation, candidate.RootOfTrustSHA256, candidate.Synthetic, candidate.RegisteredAt)
	_, err = printReadbacks(database, candidate, stdout)
	return err
}

// printReadbacks reports, per destination, whether a generation carrying the
// candidate's sealed set has been reproduced from it, and returns whether
// every destination has.
func printReadbacks(database *store.Store, candidate store.RecoveryRoot, stdout io.Writer) (bool, error) {
	readbacks, err := database.RecoveryRootReadbacks(candidate.RootOfTrustSHA256)
	if err != nil {
		return false, err
	}
	proved := map[string]store.RootReadback{}
	for _, readback := range readbacks {
		proved[readback.Destination] = readback
	}
	complete := true
	for _, destination := range target.Destinations {
		readback, ok := proved[destination]
		if !ok {
			complete = false
			fmt.Fprintf(stdout, "  readback destination=%s reproduced=false\n", destination)
			continue
		}
		fmt.Fprintf(stdout, "  readback destination=%s reproduced=true generation=%s snapshot=%s reproduced_at=%s\n",
			destination, readback.Generation, readback.Snapshot, readback.VerifiedAt)
	}
	if complete {
		fmt.Fprintln(stdout, "  readback complete=true next=print the sheet in the workbench, then `recovery-root activate --phrase <phrase on the sheet>`")
	} else {
		fmt.Fprintln(stdout, "  readback complete=false next=`backup points --source recovery-seed`, then `backup readback` from each destination that has not reproduced the point")
	}
	return complete, nil
}

func runRecoveryRootActivate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-root activate", flag.ContinueOnError)
	phrase := flags.String("phrase", "", "the activation phrase printed on the candidate's sheet")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *phrase == "" {
		return errors.New("--phrase is required: read it from the printed sheet")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	root, err := database.ActivateRecoveryRoot(*phrase, target.Destinations, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "root_activated generation=%s root_of_trust=%s synthetic=%t activated_at=%s\n",
		root.Generation, root.RootOfTrustSHA256, root.Synthetic, root.ActivatedAt)
	fmt.Fprintln(stdout, "next=destroy the previous sheet only now; the seed publisher already carries this sealed set")
	return nil
}

func runRecoveryRootDiscard(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-root discard", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	root, err := database.DiscardRecoveryRoot(time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no candidate is open")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "root_discarded generation=%s\n", root.Generation)
	return nil
}

// fileDigestHex is the bare hex sha256 the recovery records use.
func fileDigestHex(path string) (string, error) {
	digest, _, err := fileDigest(path)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(digest, "sha256:"), nil
}

// syntheticSeedTarget is the target the synthetic exercise queues its seed
// lifecycle against: a record that exists only to own those operations.
const syntheticSeedTarget = "synthetic-workbench"

// runRecoveryRootSyntheticReadback drives one complete seed lifecycle for the
// open candidate - one recovery-seed point carrying its sealed set, written to
// every destination, and one read-back from each - through the control
// plane's normal recording path, with results shaped exactly as a broker
// reports them and nothing real behind them: no repository, credential or
// capture. It refuses a candidate that is not synthetic, so a real sealed set
// can only ever be proved by a real read-back.
func runRecoveryRootSyntheticReadback(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-root synthetic-readback", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	candidate, err := database.RecoveryRootByStatus(store.RecoveryRootCandidate)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no candidate is open")
	}
	if err != nil {
		return err
	}
	if !candidate.Synthetic {
		return fmt.Errorf("candidate %s is not synthetic; only a real read-back from both repositories can prove it", candidate.Generation)
	}
	if err := database.CreateTarget(syntheticSeedTarget, nil); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
		return err
	}
	now := time.Now().UTC()
	stamp := now.Format(time.RFC3339)
	digest := candidate.RootOfTrustSHA256
	references := target.SyntheticSeedReferences(digest, now)
	generation := now.Format("20060102T150405Z")
	manifest := syntheticDigest("manifest", digest, generation)
	components := target.SeedStateComponents(references)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// record queues one operation, completes it with the broker-shaped result
	// built for that operation's identity, and records it exactly as the
	// machine API would.
	record := func(typ string, payload target.BackupPayload, result func(operationID string) any) (string, error) {
		encodedPayload, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		queued, err := database.QueueOperationPayload(syntheticSeedTarget, typ, string(encodedPayload))
		if err != nil {
			return "", err
		}
		encoded, err := json.Marshal(result(queued.ID))
		if err != nil {
			return "", err
		}
		if err := database.CompleteStepForTarget(syntheticSeedTarget, queued.ID, "execute", store.StatusSucceeded, string(encoded)); err != nil {
			return "", err
		}
		op, err := database.OperationByID(queued.ID)
		if err != nil {
			return "", err
		}
		if err := machine.RecordBackupOutcome(database, log, op, store.StatusSucceeded, string(encoded)); err != nil {
			return "", err
		}
		return queued.ID, nil
	}
	snapshots := map[string]string{}
	for _, destination := range target.Destinations {
		snapshots[destination] = "synthetic-" + destination + "-" + generation
	}
	point, err := record(target.OpBackupRun, target.BackupPayload{
		Source: target.SourceRecoverySeed, Policy: contract.PolicyStandard,
		Destinations: append([]string(nil), target.Destinations...), References: references,
	}, func(operationID string) any {
		result := target.BackupResult{
			Version: 1, Point: operationID, Kind: target.KindManual, Source: target.SourceRecoverySeed,
			Policy: contract.PolicyStandard, Outcome: store.StatusSucceeded,
			StartedAt: stamp, CompletedAt: stamp, Components: components,
			Generation: generation, ManifestSHA256: manifest, RootOfTrustSHA256: digest, Synthetic: true,
		}
		for _, destination := range target.Destinations {
			result.Destinations = append(result.Destinations, target.DestinationResult{
				Destination: destination, Outcome: store.StatusSucceeded, Snapshot: snapshots[destination],
			})
		}
		return result
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "synthetic_capture point=%s generation=%s\n", point, generation)
	for _, destination := range target.Destinations {
		readback := target.BackupPayload{
			Source: target.SourceRecoverySeed, Policy: contract.PolicyStandard, RunID: point,
			RestoreDestination: destination, RestoreSnapshot: snapshots[destination],
		}
		operation, err := record(target.OpBackupReadback, readback, func(string) any {
			return target.ReadbackResult{
				Version: 1, Action: target.ActionReadback, Point: point, Source: target.SourceRecoverySeed,
				Policy: contract.PolicyStandard, Destination: destination, Snapshot: snapshots[destination],
				Outcome: store.StatusSucceeded, StartedAt: stamp, CompletedAt: stamp,
				Files: len(components) + 1, Bytes: 4096, Components: components, ManifestSHA256: manifest,
			}
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "synthetic_readback operation=%s point=%s destination=%s\n", operation, point, destination)
	}
	fmt.Fprintf(stdout, "synthetic_readback complete point=%s generation=%s root_of_trust=%s\n", point, generation, digest)
	return nil
}

func syntheticDigest(label, rootOfTrustSHA256, generation string) string {
	sum := sha256.Sum256([]byte("synthetic:" + label + ":" + rootOfTrustSHA256 + ":" + generation))
	return hex.EncodeToString(sum[:])
}
