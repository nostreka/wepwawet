package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nostreka/wepwawet/internal/apppackage"
)

func runPackage(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet package build|inspect")
	}
	switch args[0] {
	case "build":
		flags := flag.NewFlagSet("package build", flag.ContinueOnError)
		root := flags.String("root", "", "directory containing the application payload")
		manifestPath := flags.String("manifest", "", "application manifest JSON file")
		output := flags.String("out", "", "new output archive path")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *root == "" || *manifestPath == "" || *output == "" {
			return errors.New("--root, --manifest and --out are required")
		}
		data, err := os.ReadFile(*manifestPath)
		if err != nil {
			return err
		}
		var manifest apppackage.Manifest
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&manifest); err != nil {
			return err
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return errors.New("manifest must contain one JSON object")
		}
		// Stage outside the payload so the archive can never include itself.
		staged, err := os.CreateTemp("", "wepwawet-package-*")
		if err != nil {
			return err
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		if err := apppackage.Pack(*root, manifest, staged); err != nil {
			return err
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			return err
		}
		out, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, staged)
		closeErr := out.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			os.Remove(*output)
			return err
		}
		variant, _ := apppackage.Variant(manifest.Platform)
		fmt.Fprintf(stdout, "package=%s application=%s variant=%s\n", *output, manifest.Application, variant)
		return nil
	case "inspect":
		flags := flag.NewFlagSet("package inspect", flag.ContinueOnError)
		path := flags.String("file", "", "application archive")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *path == "" {
			return errors.New("--file is required")
		}
		file, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer file.Close()
		manifest, err := apppackage.Inspect(file)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(manifest)
	default:
		return fmt.Errorf("unknown package command %q", args[0])
	}
}
