// Package apppackage packs, validates and installs declarative application packages.
package apppackage

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const manifestVersion = 1

const (
	KindUserLinux = "user/linux"
	KindUserMacOS = "user/macos"
)

var (
	identifierPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	platformPart      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// Manifest is the declarative identity and launcher contract carried by a package.
type Manifest struct {
	Version     int               `json:"version"`
	Application string            `json:"application"`
	Platform    string            `json:"platform"`
	Commands    map[string]string `json:"commands"`
	Desktop     *Desktop          `json:"desktop,omitempty"`
	Restart     string            `json:"restart,omitempty"`
}

// Desktop describes one graphical launcher: a Linux executable (an AppImage
// or its packaged startup entry) or a macOS application bundle.
type Desktop struct {
	Name           string `json:"name"`
	Executable     string `json:"executable,omitempty"`
	Bundle         string `json:"bundle,omitempty"`
	Icon           string `json:"icon,omitempty"`
	StartupWMClass string `json:"startup_wm_class,omitempty"`
}

// Validate checks the complete platform-independent manifest contract.
func Validate(manifest Manifest) error {
	if manifest.Version != manifestVersion {
		return fmt.Errorf("manifest version must be %d", manifestVersion)
	}
	if !identifierPattern.MatchString(manifest.Application) {
		return fmt.Errorf("application %q is not a registry identifier", manifest.Application)
	}
	if err := validPlatform(manifest.Platform); err != nil {
		return err
	}
	if manifest.Commands == nil {
		return fmt.Errorf("manifest commands must be an object")
	}
	for name, executable := range manifest.Commands {
		if !identifierPattern.MatchString(name) {
			return fmt.Errorf("command %q is not a registry identifier", name)
		}
		if err := validPackagePath(executable); err != nil {
			return fmt.Errorf("command %q: %w", name, err)
		}
	}
	if manifest.Restart != "" {
		if !strings.HasPrefix(manifest.Platform, "darwin/") && !strings.HasPrefix(manifest.Platform, "linux/") {
			return fmt.Errorf("restart is only valid for a Linux or macOS package")
		}
		if err := validPackagePath(manifest.Restart); err != nil {
			return fmt.Errorf("restart executable: %w", err)
		}
	}
	if manifest.Desktop == nil {
		return nil
	}
	desktop := manifest.Desktop
	if desktop.Name == "" || desktop.Name == "." || desktop.Name == ".." ||
		strings.ContainsAny(desktop.Name, `/\`) || strings.IndexFunc(desktop.Name, func(r rune) bool { return r < ' ' }) >= 0 {
		return fmt.Errorf("desktop name %q is not usable as an application name", desktop.Name)
	}
	if (desktop.Executable == "") == (desktop.Bundle == "") {
		return fmt.Errorf("desktop must name exactly one executable or bundle")
	}
	if desktop.Executable != "" {
		if !strings.HasPrefix(manifest.Platform, "linux/") {
			return fmt.Errorf("desktop executable is only valid for a Linux package")
		}
		if err := validPackagePath(desktop.Executable); err != nil {
			return fmt.Errorf("desktop executable: %w", err)
		}
	}
	if desktop.Bundle != "" {
		if !strings.HasPrefix(manifest.Platform, "darwin/") {
			return fmt.Errorf("desktop bundle is only valid for a macOS package")
		}
		if err := validPackagePath(desktop.Bundle); err != nil {
			return fmt.Errorf("desktop bundle: %w", err)
		}
		if !strings.HasSuffix(desktop.Bundle, ".app") {
			return fmt.Errorf("desktop bundle %q is not an .app directory", desktop.Bundle)
		}
	}
	if desktop.StartupWMClass != "" && (!strings.HasPrefix(manifest.Platform, "linux/") ||
		strings.IndexFunc(desktop.StartupWMClass, func(r rune) bool { return r < ' ' || r == 127 }) >= 0) {
		return fmt.Errorf("desktop startup_wm_class must be a Linux window class without control characters")
	}
	if desktop.Icon != "" {
		if err := validPackagePath(desktop.Icon); err != nil {
			return fmt.Errorf("desktop icon: %w", err)
		}
		if !strings.HasSuffix(strings.ToLower(desktop.Icon), ".png") {
			return fmt.Errorf("desktop icon %q is not a PNG", desktop.Icon)
		}
	}
	return nil
}

// Variant returns the canonical registry variant for an application package platform.
func Variant(platform string) (string, error) {
	if err := validPlatform(platform); err != nil {
		return "", err
	}
	return "application-" + strings.ReplaceAll(platform, "/", "-"), nil
}

// Platform maps an executor kind and architecture to a package platform.
func Platform(kind, architecture string) (string, error) {
	if !platformPart.MatchString(architecture) {
		return "", fmt.Errorf("architecture %q is invalid", architecture)
	}
	var operatingSystem string
	switch kind {
	case KindUserLinux:
		operatingSystem = "linux"
	case KindUserMacOS:
		operatingSystem = "darwin"
	default:
		return "", fmt.Errorf("executor kind %q cannot host an application package", kind)
	}
	return operatingSystem + "/" + architecture, nil
}

func validPlatform(platform string) error {
	operatingSystem, architecture, found := strings.Cut(platform, "/")
	if !found || strings.Contains(architecture, "/") ||
		!platformPart.MatchString(operatingSystem) || !platformPart.MatchString(architecture) {
		return fmt.Errorf("platform %q must have the form operating-system/architecture", platform)
	}
	return nil
}

func validPackagePath(name string) error {
	if name == "" || strings.Contains(name, `\`) || strings.IndexFunc(name, func(r rune) bool { return r < ' ' }) >= 0 ||
		path.IsAbs(name) || path.Clean(name) != name || name == "." || strings.HasPrefix(name, "../") {
		return fmt.Errorf("package path %q is not a confined relative path", name)
	}
	return nil
}

func validVersion(version string) error {
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("revision %q is not a registry version", version)
	}
	return nil
}

// Root is the canonical installation root for application inside home.
func Root(home, application string) string {
	return filepath.Join(home, ".local", "libexec", application)
}

// ReleasesDir is the immutable revision directory below root.
func ReleasesDir(root string) string { return filepath.Join(root, "releases") }

// RevisionDir is one exact immutable version below root.
func RevisionDir(root, version string) string { return filepath.Join(ReleasesDir(root), version) }

// Selector is the stable link used by all launchers.
func Selector(root string) string { return filepath.Join(root, "current") }
