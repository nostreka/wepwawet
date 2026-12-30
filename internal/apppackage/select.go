package apppackage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const selectionReceiptName = ".wepwawet-application-selection.json"

type assetReceipt struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
}

type selectionReceipt struct {
	Application string         `json:"application"`
	Version     string         `json:"version"`
	Selector    string         `json:"selector"`
	Assets      []assetReceipt `json:"assets"`
}

type desiredAsset struct {
	assetReceipt
	linkTarget string
	body       []byte
	mode       fs.FileMode
	buildTree  func(string) error
}

// Select atomically redirects the package's stable selector and launchers to
// version. Existing paths are changed only when a receipt proves this package
// engine owns them.
func Select(home, application, version string) (string, error) {
	if !identifierPattern.MatchString(application) {
		return "", fmt.Errorf("application %q is not a registry identifier", application)
	}
	if err := validVersion(version); err != nil {
		return "", err
	}
	root := Root(home, application)
	revision, err := readRevisionReceipt(RevisionDir(root, version))
	if err != nil {
		return "", fmt.Errorf("revision %s is not a verified application package: %w", version, err)
	}
	if revision.Application != application || revision.Version != version {
		return "", fmt.Errorf("revision %s belongs to %s/%s", version, revision.Application, revision.Version)
	}
	if err := validatePayload(RevisionDir(root, version), revision.Manifest); err != nil {
		return "", fmt.Errorf("revision %s is not launchable: %w", version, err)
	}

	receiptPath := filepath.Join(root, selectionReceiptName)
	oldReceipt, hasReceipt, err := loadSelectionReceipt(receiptPath)
	if err != nil {
		return "", err
	}
	previous := ""
	oldAssets := map[string]assetReceipt{}
	if hasReceipt {
		if oldReceipt.Application != application {
			return "", fmt.Errorf("selection receipt belongs to application %q", oldReceipt.Application)
		}
		if err := validateSelectedState(home, root, oldReceipt, true); err != nil {
			return "", err
		}
		if _, err := os.Lstat(Selector(root)); err == nil {
			previous = oldReceipt.Version
		}
		for _, asset := range oldReceipt.Assets {
			oldAssets[asset.Path] = asset
		}
	} else {
		previous, err = legacySelected(root, application)
		if err != nil {
			return "", err
		}
	}

	assets, err := launcherAssets(home, root, version, revision.Manifest)
	if err != nil {
		return "", err
	}
	newAssets := map[string]desiredAsset{}
	for _, asset := range assets {
		if _, duplicate := newAssets[asset.Path]; duplicate {
			return "", fmt.Errorf("manifest maps more than one launcher to %s", asset.Path)
		}
		newAssets[asset.Path] = asset
		path := filepath.Join(home, filepath.FromSlash(asset.Path))
		if _, err := os.Lstat(path); err == nil {
			if _, owned := oldAssets[asset.Path]; !owned {
				return "", fmt.Errorf("refusing to replace unmanaged launcher %s", path)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}

	prepared := map[string]string{}
	cleanupPrepared := func() {
		for _, staged := range prepared {
			if staged != "" {
				os.RemoveAll(staged)
			}
		}
	}
	defer cleanupPrepared()
	for _, asset := range assets {
		destination := filepath.Join(home, filepath.FromSlash(asset.Path))
		staged, fingerprint, err := stageAsset(destination, asset)
		if err != nil {
			return "", err
		}
		asset.Fingerprint = fingerprint
		newAssets[asset.Path] = asset
		prepared[destination] = staged
	}

	selectorTarget := filepath.Join("releases", version)
	selectorStaged, err := stageSymlink(Selector(root), selectorTarget)
	if err != nil {
		return "", err
	}
	prepared[Selector(root)] = selectorStaged

	assetReceipts := make([]assetReceipt, 0, len(newAssets))
	for _, asset := range newAssets {
		assetReceipts = append(assetReceipts, asset.assetReceipt)
	}
	sort.Slice(assetReceipts, func(i, j int) bool { return assetReceipts[i].Path < assetReceipts[j].Path })
	newReceipt := selectionReceipt{Application: application, Version: version, Selector: selectorTarget, Assets: assetReceipts}
	receiptStaged, err := stageJSON(receiptPath, newReceipt)
	if err != nil {
		return "", err
	}
	prepared[receiptPath] = receiptStaged

	destinations := make([]string, 0, len(oldAssets)+len(newAssets)+2)
	seen := map[string]bool{}
	for relative := range oldAssets {
		path := filepath.Join(home, filepath.FromSlash(relative))
		seen[path] = true
		destinations = append(destinations, path)
	}
	for relative := range newAssets {
		path := filepath.Join(home, filepath.FromSlash(relative))
		if !seen[path] {
			seen[path] = true
			destinations = append(destinations, path)
		}
	}
	sort.Strings(destinations)
	destinations = append(destinations, Selector(root), receiptPath)
	if err := replaceTransaction(destinations, prepared); err != nil {
		return "", err
	}
	return previous, nil
}

func launcherAssets(home, root, version string, manifest Manifest) ([]desiredAsset, error) {
	assets := make([]desiredAsset, 0, len(manifest.Commands)*2+1)
	commandNames := make([]string, 0, len(manifest.Commands))
	for name := range manifest.Commands {
		commandNames = append(commandNames, name)
	}
	sort.Strings(commandNames)
	for _, name := range commandNames {
		destination := filepath.Join(home, ".local", "bin", name)
		launcher := filepath.Join(root, "launchers", name)
		target := launcher
		relativeTarget, err := filepath.Rel(filepath.Dir(destination), target)
		if err != nil {
			return nil, err
		}
		assets = append(assets, desiredAsset{
			assetReceipt: assetReceipt{Path: filepath.ToSlash(filepath.Join(".local", "bin", name)), Kind: "symlink"},
			linkTarget:   relativeTarget,
		})
		assets = append(assets, desiredAsset{
			assetReceipt: assetReceipt{Path: filepath.ToSlash(filepath.Join(".local", "libexec", manifest.Application, "launchers", name)), Kind: "file"},
			body:         commandLauncher(root, manifest.Commands[name]),
			mode:         0o755,
		})
	}
	if manifest.Desktop == nil {
		return assets, nil
	}
	if manifest.Desktop.Executable != "" {
		relative := filepath.ToSlash(filepath.Join(".local", "share", "applications", "wepwawet-"+manifest.Application+".desktop"))
		assets = append(assets, desiredAsset{
			assetReceipt: assetReceipt{Path: relative, Kind: "file"},
			body:         linuxDesktop(root, version, manifest),
		})
		return assets, nil
	}
	relative := filepath.ToSlash(filepath.Join("Applications", manifest.Desktop.Name+".app"))
	assets = append(assets, desiredAsset{
		assetReceipt: assetReceipt{Path: relative, Kind: "tree"},
		buildTree: func(destination string) error {
			return buildMacOSLauncher(destination, root, RevisionDir(root, version), manifest)
		},
	})
	return assets, nil
}

func commandLauncher(root, executable string) []byte {
	script := `#!/bin/sh
set -eu
root=` + shellLiteral(root) + `
selection=$(/usr/bin/readlink "$root/current")
case "$selection" in
  releases/*) version=${selection#releases/} ;;
  *) echo "invalid application selection: $selection" >&2; exit 1 ;;
esac
case "$version" in
  ""|.*|*/*|*\\*) echo "invalid application selection: $selection" >&2; exit 1 ;;
esac
exec "$root/releases/$version/"` + shellLiteral(executable) + ` "$@"
`
	return []byte(script)
}

func linuxDesktop(root, version string, manifest Manifest) []byte {
	desktop := manifest.Desktop
	executable := filepath.Join(RevisionDir(root, version), filepath.FromSlash(desktop.Executable))
	var body strings.Builder
	body.WriteString("[Desktop Entry]\nType=Application\nName=")
	body.WriteString(desktopValue(desktop.Name))
	body.WriteString("\nExec=")
	body.WriteString(desktopExecArgument(executable))
	body.WriteByte('\n')
	if desktop.Icon != "" {
		body.WriteString("Icon=")
		body.WriteString(filepath.Join(Selector(root), filepath.FromSlash(desktop.Icon)))
		body.WriteByte('\n')
	}
	if desktop.StartupWMClass != "" {
		body.WriteString("StartupWMClass=")
		body.WriteString(desktopValue(desktop.StartupWMClass))
		body.WriteByte('\n')
	}
	body.WriteString("Terminal=false\n")
	return []byte(body.String())
}

func desktopValue(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return replacer.Replace(value)
}

func desktopExecArgument(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", `\$`, "%", "%%")
	return `"` + replacer.Replace(value) + `"`
}

func buildMacOSLauncher(destination, root, revisionDir string, manifest Manifest) error {
	executable := filepath.Join(destination, "Contents", "MacOS", "WepwawetLauncher")
	info := filepath.Join(destination, "Contents", "Info.plist")
	if err := os.MkdirAll(filepath.Dir(executable), 0o755); err != nil {
		return err
	}
	bundle := filepath.Join(Selector(root), filepath.FromSlash(manifest.Desktop.Bundle))
	script := "#!/bin/sh\nset -eu\nexec /usr/bin/open -n " + shellLiteral(bundle) + " --args \"$@\"\n"
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		return err
	}
	identifier := strings.ReplaceAll(manifest.Application, "_", "-")
	iconProperty := ""
	if manifest.Desktop.Icon != "" {
		resources := filepath.Join(destination, "Contents", "Resources")
		if err := os.MkdirAll(resources, 0o755); err != nil {
			return err
		}
		source := filepath.Join(revisionDir, filepath.FromSlash(manifest.Desktop.Icon))
		input, err := os.Open(source)
		if err != nil {
			return err
		}
		output, err := os.OpenFile(filepath.Join(resources, "icon.png"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			input.Close()
			return err
		}
		_, copyErr := io.Copy(output, input)
		inputErr, outputErr := input.Close(), output.Close()
		if copyErr != nil {
			return copyErr
		}
		if inputErr != nil {
			return inputErr
		}
		if outputErr != nil {
			return outputErr
		}
		iconProperty = "\n  <key>CFBundleIconFile</key><string>icon.png</string>"
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>` + html.EscapeString(manifest.Desktop.Name) + `</string>
  <key>CFBundleExecutable</key><string>WepwawetLauncher</string>
  <key>CFBundleIdentifier</key><string>re.nos.wepwawet.` + html.EscapeString(identifier) + `</string>
  <key>CFBundleName</key><string>` + html.EscapeString(manifest.Desktop.Name) + `</string>
  <key>CFBundlePackageType</key><string>APPL</string>` + iconProperty + `
</dict></plist>
`
	return os.WriteFile(info, []byte(plist), 0o644)
}

func shellLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func stageAsset(destination string, asset desiredAsset) (string, string, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return "", "", err
	}
	var staged string
	var err error
	switch asset.Kind {
	case "symlink":
		staged, err = stageSymlink(destination, asset.linkTarget)
	case "file":
		mode := asset.mode
		if mode == 0 {
			mode = 0o644
		}
		staged, err = stageFile(destination, asset.body, mode)
	case "tree":
		staged, err = os.MkdirTemp(filepath.Dir(destination), "."+filepath.Base(destination)+".staging-")
		if err == nil {
			err = asset.buildTree(staged)
		}
	default:
		err = fmt.Errorf("unknown launcher asset kind %q", asset.Kind)
	}
	if err != nil {
		if staged != "" {
			os.RemoveAll(staged)
		}
		return "", "", err
	}
	fingerprint, err := assetFingerprint(staged, asset.Kind)
	if err != nil {
		os.RemoveAll(staged)
		return "", "", err
	}
	return staged, fingerprint, nil
}

func stageSymlink(destination, target string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), "."+filepath.Base(destination)+".staging-")
	if err != nil {
		return "", err
	}
	staged := temporary.Name()
	if err := temporary.Close(); err != nil {
		os.Remove(staged)
		return "", err
	}
	if err := os.Remove(staged); err != nil {
		return "", err
	}
	if err := os.Symlink(target, staged); err != nil {
		return "", err
	}
	return staged, nil
}

func stageFile(destination string, body []byte, mode fs.FileMode) (string, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), "."+filepath.Base(destination)+".staging-")
	if err != nil {
		return "", err
	}
	staged := temporary.Name()
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		os.Remove(staged)
		return "", err
	}
	if _, err := temporary.Write(body); err != nil {
		temporary.Close()
		os.Remove(staged)
		return "", err
	}
	if err := temporary.Close(); err != nil {
		os.Remove(staged)
		return "", err
	}
	return staged, nil
}

func stageJSON(destination string, value any) (string, error) {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "", err
	}
	return stageFile(destination, append(body, '\n'), 0o644)
}

func assetFingerprint(path, kind string) (string, error) {
	switch kind {
	case "symlink":
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		return "symlink:" + target, nil
	case "file":
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("launcher %s is not a regular file", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		digest := sha256.New()
		_, copyErr := io.Copy(digest, file)
		closeErr := file.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		return fmt.Sprintf("file:%04o:%s", info.Mode().Perm(), hex.EncodeToString(digest.Sum(nil))), nil
	case "tree":
		digest, err := treeDigest(path, "")
		if err != nil {
			return "", err
		}
		return "tree:" + digest, nil
	default:
		return "", fmt.Errorf("unknown launcher asset kind %q", kind)
	}
}

func loadSelectionReceipt(path string) (selectionReceipt, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return selectionReceipt{}, false, nil
	}
	if err != nil {
		return selectionReceipt{}, false, err
	}
	var receipt selectionReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return selectionReceipt{}, false, err
	}
	return receipt, true, nil
}

func validateSelectedState(home, root string, receipt selectionReceipt, allowMissingSelector bool) error {
	if err := validVersion(receipt.Version); err != nil {
		return err
	}
	if receipt.Selector != filepath.Join("releases", receipt.Version) {
		return fmt.Errorf("selection receipt has invalid selector %q", receipt.Selector)
	}
	target, err := os.Readlink(Selector(root))
	if errors.Is(err, os.ErrNotExist) && allowMissingSelector {
		// The receipt proves this absent path was ours, so selection may repair it.
	} else if err != nil || target != receipt.Selector {
		return fmt.Errorf("owned selector %s has changed", Selector(root))
	}
	if _, err := readRevisionReceipt(RevisionDir(root, receipt.Version)); err != nil {
		return fmt.Errorf("selected revision %s is no longer verified: %w", receipt.Version, err)
	}
	seen := map[string]bool{}
	for _, asset := range receipt.Assets {
		if seen[asset.Path] || !allowedAssetPath(asset.Path, receipt.Application) {
			return fmt.Errorf("selection receipt contains invalid launcher path %q", asset.Path)
		}
		seen[asset.Path] = true
		assetPath := filepath.Join(home, filepath.FromSlash(asset.Path))
		actual, err := assetFingerprint(assetPath, asset.Kind)
		if errors.Is(err, os.ErrNotExist) && allowMissingSelector {
			continue
		}
		if err != nil || actual != asset.Fingerprint {
			return fmt.Errorf("owned launcher %s has changed", assetPath)
		}
	}
	return nil
}

func allowedAssetPath(relative, application string) bool {
	if err := validPackagePath(relative); err != nil {
		return false
	}
	if strings.HasPrefix(relative, ".local/bin/") {
		return !strings.Contains(strings.TrimPrefix(relative, ".local/bin/"), "/") && identifierPattern.MatchString(filepath.Base(relative))
	}
	launcherPrefix := ".local/libexec/" + application + "/launchers/"
	if strings.HasPrefix(relative, launcherPrefix) {
		return !strings.Contains(strings.TrimPrefix(relative, launcherPrefix), "/") && identifierPattern.MatchString(filepath.Base(relative))
	}
	if relative == ".local/share/applications/wepwawet-"+application+".desktop" {
		return true
	}
	if strings.HasPrefix(relative, "Applications/") {
		name := strings.TrimPrefix(relative, "Applications/")
		return !strings.Contains(name, "/") && strings.HasSuffix(name, ".app") && len(name) > len(".app")
	}
	return false
}

func legacySelected(root, application string) (string, error) {
	info, err := os.Lstat(Selector(root))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return "", fmt.Errorf("refusing to replace unmanaged selector %s", Selector(root))
	}
	target, err := os.Readlink(Selector(root))
	if err != nil {
		return "", err
	}
	resolved := target
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(root, resolved)
	}
	relative, err := filepath.Rel(ReleasesDir(root), filepath.Clean(resolved))
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("selector %s is not Wepwawet-owned", Selector(root))
	}
	version := strings.Split(relative, string(os.PathSeparator))[0]
	if err := validVersion(version); err != nil {
		return "", fmt.Errorf("selector %s is not Wepwawet-owned", Selector(root))
	}
	if err := realRevisionDirectory(root, version); err != nil {
		return "", err
	}
	resolvedTarget, err := filepath.EvalSymlinks(Selector(root))
	if err != nil {
		return "", err
	}
	insideRevision, err := filepath.Rel(RevisionDir(root, version), resolvedTarget)
	if err != nil || insideRevision == ".." || strings.HasPrefix(insideRevision, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("selector %s resolves outside its owned revision", Selector(root))
	}
	if receipt, receiptErr := readRevisionReceipt(RevisionDir(root, version)); receiptErr == nil &&
		receipt.Application == application && receipt.Version == version {
		return version, nil
	}
	if _, err := readLegacyRevisionReceipt(RevisionDir(root, version), application, version); err != nil {
		return "", fmt.Errorf("selector %s has no matching Wepwawet receipt: %w", Selector(root), err)
	}
	return version, nil
}

func realRevisionDirectory(root, version string) error {
	for _, directory := range []string{ReleasesDir(root), RevisionDir(root, version)} {
		info, err := os.Lstat(directory)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is not an owned revision directory", directory)
		}
	}
	return nil
}

type replacement struct {
	destination string
	staged      string
	backup      string
	installed   bool
}

func replaceTransaction(destinations []string, staged map[string]string) error {
	replacements := make([]replacement, 0, len(destinations))
	rollback := func() {
		for index := len(replacements) - 1; index >= 0; index-- {
			replacement := replacements[index]
			if replacement.installed {
				os.RemoveAll(replacement.destination)
			}
			if replacement.backup != "" {
				_ = os.Rename(replacement.backup, replacement.destination)
			}
		}
	}
	for _, destination := range destinations {
		replacement := replacement{destination: destination, staged: staged[destination]}
		if _, err := os.Lstat(destination); err == nil {
			backup, err := unusedSibling(destination, ".backup-")
			if err != nil {
				rollback()
				return err
			}
			if err := os.Rename(destination, backup); err != nil {
				rollback()
				return err
			}
			replacement.backup = backup
		} else if !errors.Is(err, os.ErrNotExist) {
			rollback()
			return err
		}
		replacements = append(replacements, replacement)
		if replacement.staged != "" {
			if err := os.Rename(replacement.staged, destination); err != nil {
				rollback()
				return err
			}
			replacements[len(replacements)-1].installed = true
			staged[destination] = ""
		}
	}
	for _, replacement := range replacements {
		if replacement.backup != "" {
			if err := os.RemoveAll(replacement.backup); err != nil {
				return err
			}
		}
	}
	return nil
}

func unusedSibling(destination, suffix string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), "."+filepath.Base(destination)+suffix)
	if err != nil {
		return "", err
	}
	path := temporary.Name()
	if err := temporary.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return path, nil
}
