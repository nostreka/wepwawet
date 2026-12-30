package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nostreka/wepwawet/internal/userconfig"
)

func runUserConfiguration(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet user-configuration build|inspect")
	}
	switch args[0] {
	case "build":
		flags := flag.NewFlagSet("user-configuration build", flag.ContinueOnError)
		root := flags.String("root", "", "directory containing mapped payload sources")
		configuration := flags.String("configuration", "", "configuration identifier")
		sourceCommit := flags.String("source-commit", "", "exact source commit")
		variant := flags.String("variant", "", "user-linux or user-macos")
		output := flags.String("out", "", "new output archive path")
		var files, directories mappingFlags
		flags.Var(&files, "file", "managed target=payload/source mapping (repeatable)")
		flags.Var(&directories, "directory", "managed target=payload/source mapping (repeatable)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *root == "" || *configuration == "" || *sourceCommit == "" || *variant == "" || *output == "" {
			return errors.New("--root, --configuration, --source-commit, --variant and --out are required")
		}
		manifest, err := userconfig.BuildManifest(*root, *configuration, *sourceCommit, *variant, files, directories)
		if err != nil {
			return err
		}
		staged, err := os.CreateTemp("", "wepwawet-user-configuration-*")
		if err != nil {
			return err
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		if err := userconfig.Pack(*root, manifest, staged); err != nil {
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
		if err := errors.Join(copyErr, out.Close()); err != nil {
			os.Remove(*output)
			return err
		}
		fmt.Fprintf(stdout, "package=%s family=config-%s variant=%s source_commit=%s\n",
			*output, manifest.Configuration, manifest.Variant, manifest.SourceCommit)
		return nil
	case "inspect":
		flags := flag.NewFlagSet("user-configuration inspect", flag.ContinueOnError)
		archive := flags.String("file", "", "user configuration archive")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *archive == "" {
			return errors.New("--file is required")
		}
		file, err := os.Open(*archive)
		if err != nil {
			return err
		}
		defer file.Close()
		manifest, err := userconfig.Inspect(file)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "format=%s configuration=%s source_commit=%s variant=%s files=%d directories=%d\n",
			manifest.Format, manifest.Configuration, manifest.SourceCommit, manifest.Variant,
			len(manifest.Files), len(manifest.Directories))
		return nil
	default:
		return fmt.Errorf("unknown user-configuration command %q", args[0])
	}
}

type mappingFlags map[string]string

func (values *mappingFlags) String() string { return "" }

func (values *mappingFlags) Set(value string) error {
	target, source, found := strings.Cut(value, "=")
	if !found || target == "" || source == "" {
		return errors.New("mapping must have the form target=source")
	}
	if *values == nil {
		*values = map[string]string{}
	}
	if _, repeated := (*values)[target]; repeated {
		return fmt.Errorf("target %q is repeated", target)
	}
	(*values)[target] = source
	return nil
}
