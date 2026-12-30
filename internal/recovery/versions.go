package recovery

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// ReleaseFile is written by the image build and names the exact toolchain
// the image carries. The console banner and `recovery versions` print it.
const ReleaseFile = "/etc/wepwawet-recovery/release.json"

// Release is the image's identity: version, build inputs and tool versions.
type Release struct {
	Format  string            `json:"format"`
	Version string            `json:"version"`
	BuiltAt string            `json:"built_at"`
	Tools   map[string]string `json:"tools"`
}

// PrintVersions writes the recovery console banner: the image release with
// its recorded tool versions, then the versions the tools report right now,
// so a tampered or degraded image shows the difference on the console.
func PrintVersions(w io.Writer) error {
	fmt.Fprintln(w, "wepwawet recovery console")
	body, err := os.ReadFile(ReleaseFile)
	if err != nil {
		fmt.Fprintf(w, "image: no release record at %s (not the official recovery image)\n", ReleaseFile)
	} else {
		var release Release
		if err := json.Unmarshal(body, &release); err != nil {
			return fmt.Errorf("%s is unusable", ReleaseFile)
		}
		fmt.Fprintf(w, "image: version=%s built_at=%s\n", release.Version, release.BuiltAt)
		names := make([]string, 0, len(release.Tools))
		for name := range release.Tools {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(w, "  %-12s %s\n", name, release.Tools[name])
		}
	}
	fmt.Fprintln(w, "live:")
	for _, probe := range []struct {
		name string
		args []string
	}{
		{"kopia", []string{"kopia", "--version"}},
		{"age", []string{"age", "--version"}},
		{"ansible", []string{"ansible", "--version"}},
		{"ssh", []string{"ssh", "-V"}},
		{"nvim", []string{"nvim", "--version"}},
	} {
		fmt.Fprintf(w, "  %-12s %s\n", probe.name, firstLine(probe.args))
	}
	fmt.Fprintf(w, "workspace: %s (memory-backed; destroyed with this VM)\n", DefaultWorkspace)
	return nil
}

func firstLine(args []string) string {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "missing"
	}
	line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	return strings.TrimSpace(line)
}
