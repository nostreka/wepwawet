package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/nostreka/wepwawet/internal/target"
)

const recoverySeedUsage = "usage: wepwawet recovery-seed <input-manifest|synthetic-material|sealed-material>"

// runRecoverySeed owns the root-side tools that prepare the seed inputs on the
// seed target. Assembly, publication and read-back of the seed itself are
// ordinary backup points: `backup run --source recovery-seed`, `backup points
// --source recovery-seed` and `backup readback`.
func runRecoverySeed(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(recoverySeedUsage)
	}
	switch args[0] {
	case "input-manifest":
		return runRecoverySeedInputManifest(args[1:], stdout)
	case "synthetic-material":
		return runRecoverySeedSyntheticMaterial(args[1:], stdout)
	case "sealed-material":
		return runRecoverySeedSealedMaterial(args[1:], stdout)
	default:
		return errors.New(recoverySeedUsage)
	}
}

// runRecoverySeedInputManifest binds one delivered input directory. It runs
// as root on the seed target, after the deliverer wrote the last file.
func runRecoverySeedInputManifest(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-seed input-manifest", flag.ContinueOnError)
	dir := flags.String("dir", "", "delivered input directory to bind")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if err := target.WriteSeedInputManifest(*dir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "seed_input_manifest=%s/manifest.json\n", *dir)
	return nil
}

// runRecoverySeedSyntheticMaterial writes a synthetic sealed set for
// exercising publication and read-back. It involves no operator secret and
// no sheet will ever authorize its manifest.
func runRecoverySeedSyntheticMaterial(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-seed synthetic-material", flag.ContinueOnError)
	dir := flags.String("dir", "", "root-of-trust input directory to fill with synthetic envelopes")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if err := target.WriteSyntheticRootOfTrust(*dir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "seed_synthetic_material=%s items=%d\n", *dir, len(target.RootOfTrustItems))
	return nil
}

// runRecoverySeedSealedMaterial installs an exported workbench candidate as
// the sealed root-of-trust input. It runs as root on the seed target; the
// next seed publication carries the candidate's set.
func runRecoverySeedSealedMaterial(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery-seed sealed-material", flag.ContinueOnError)
	dir := flags.String("dir", "", "root-of-trust input directory to replace")
	candidate := flags.String("candidate", "", "directory exported with `wepwawet recovery export --type candidate`")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *candidate == "" {
		return errors.New("--dir and --candidate are required")
	}
	manifest, err := target.InstallRootOfTrust(*dir, *candidate)
	if err != nil {
		return err
	}
	digest, err := fileDigestHex(*dir + "/manifest.json")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "seed_sealed_material=%s root_of_trust=%s recipient=%s synthetic=%t items=%d\n",
		*dir, digest, manifest.Recipient, manifest.Synthetic, len(manifest.Items))
	return nil
}
