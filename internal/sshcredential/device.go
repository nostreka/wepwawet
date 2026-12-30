package sshcredential

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/instance"
	"golang.org/x/crypto/ssh"
)

var deviceID = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// DeviceKey contains public material only. Device authorization and removal
// happen through the device's owning infrastructure adapter, not the signer.
type DeviceKey struct {
	Host        string `json:"host"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

func deviceRoot(home, host string) string { return filepath.Join(Root(home), "devices", host) }
func DevicePrivateKeyPath(home, host string) string {
	return filepath.Join(deviceRoot(home, host), "current", "id_ed25519")
}

func validateDevices(devices map[string]string) error {
	suffix := "." + instance.Current().PrivateDomain
	for host, canonical := range devices {
		label, ok := strings.CutSuffix(canonical, suffix)
		if !deviceID.MatchString(host) || !ok || !deviceID.MatchString(label) {
			return errors.New("invalid dedicated SSH key host")
		}
	}
	return nil
}

func ensureDeviceKeys(home string, devices map[string]string) error {
	return withDeviceLock(home, func() error { return ensureDeviceKeysLocked(home, devices) })
}
func ensureDeviceKeysLocked(home string, devices map[string]string) error {
	if err := validateDevices(devices); err != nil {
		return err
	}
	if len(devices) == 0 {
		return nil
	}
	if err := ensureDirectory(filepath.Join(Root(home), "devices")); err != nil {
		return err
	}
	for host := range devices {
		root := deviceRoot(home, host)
		if err := ensureRoot(root, contract.BindingSSHInfraAdmin); err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(root, "current")); errors.Is(err, os.ErrNotExist) {
			if _, err := prepareDevice(root, host); err != nil {
				return err
			}
			if err := activateDevice(root, ""); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if _, err := readDevice(root, host, "current"); err != nil {
			return err
		}
	}
	return nil
}

func observeDeviceKeys(home string, devices map[string]string) error {
	return withDeviceLock(home, func() error { return observeDeviceKeysLocked(home, devices) })
}
func observeDeviceKeysLocked(home string, devices map[string]string) error {
	if err := validateDevices(devices); err != nil {
		return err
	}
	for host := range devices {
		if _, err := readDevice(deviceRoot(home, host), host, "current"); err != nil {
			return err
		}
	}
	return nil
}

func selectedDevices(home string) (map[string]string, error) {
	body, err := os.ReadFile(filepath.Join(filepath.Dir(ConfigPath(home)), receiptName))
	if err != nil {
		return nil, err
	}
	var selected receipt
	if err := json.Unmarshal(body, &selected); err != nil {
		return nil, err
	}
	if err := validateDevices(selected.DeviceHosts); err != nil {
		return nil, err
	}
	if selected.Binding != contract.BindingSSHInfraAdmin {
		return nil, errors.New("missing SSH credential ownership")
	}
	return selected.DeviceHosts, nil
}

// DevicePublicKey reads a selected device key without exposing private bytes.
func DevicePublicKey(home, host string) (DeviceKey, error) {
	var key DeviceKey
	err := withDeviceLock(home, func() error {
		var err error
		key, err = devicePublicKeyLocked(home, host)
		return err
	})
	return key, err
}
func devicePublicKeyLocked(home, host string) (DeviceKey, error) {
	if err := desiredDevice(home, host); err != nil {
		return DeviceKey{}, err
	}
	return readDevice(deviceRoot(home, host), host, "current")
}

func desiredDevice(home, host string) error {
	devices, err := selectedDevices(home)
	if err != nil {
		return err
	}
	if _, ok := devices[host]; !ok {
		return errors.New("device key is not selected by this executor's SSH policy")
	}
	return nil
}

// PrepareDeviceKey retains the working key and creates one idempotent pending
// generation. Install its public key on the device before activation.
func PrepareDeviceKey(home, host string) (DeviceKey, error) {
	var key DeviceKey
	err := withDeviceLock(home, func() error {
		var err error
		key, err = prepareDeviceKeyLocked(home, host)
		return err
	})
	return key, err
}
func prepareDeviceKeyLocked(home, host string) (DeviceKey, error) {
	if err := desiredDevice(home, host); err != nil {
		return DeviceKey{}, err
	}
	if _, err := readDevice(deviceRoot(home, host), host, "current"); err != nil {
		return DeviceKey{}, err
	}
	return prepareDevice(deviceRoot(home, host), host)
}

// ActivateDeviceKey selects the fingerprint the operator has authorized on the
// device. It returns the old public key for removal from authorized_keys.
func ActivateDeviceKey(home, host, fingerprint string) (DeviceKey, error) {
	var key DeviceKey
	err := withDeviceLock(home, func() error {
		var err error
		key, err = activateDeviceKeyLocked(home, host, fingerprint)
		return err
	})
	return key, err
}
func activateDeviceKeyLocked(home, host, fingerprint string) (DeviceKey, error) {
	if err := desiredDevice(home, host); err != nil {
		return DeviceKey{}, err
	}
	if fingerprint == "" {
		return DeviceKey{}, errors.New("expected prepared key fingerprint")
	}
	root := deviceRoot(home, host)
	old, err := readDevice(root, host, "current")
	if err != nil {
		return DeviceKey{}, err
	}
	if old.Fingerprint == fingerprint {
		return finishDeviceActivation(root)
	}
	if err := activateDevice(root, fingerprint); err != nil {
		return DeviceKey{}, err
	}
	return old, nil
}

func prepareDevice(root, host string) (DeviceKey, error) {
	if _, err := os.Lstat(filepath.Join(root, "pending")); err == nil {
		return readDevice(root, host, "pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return DeviceKey{}, err
	}
	generations := filepath.Join(root, "generations")
	if err := ensureDirectory(generations); err != nil {
		return DeviceKey{}, err
	}
	stage, err := os.MkdirTemp(generations, "key-")
	if err != nil {
		return DeviceKey{}, err
	}
	_, _, err = ensureKey(stage)
	if err != nil {
		os.RemoveAll(stage)
		return DeviceKey{}, err
	}
	if err := os.Symlink(filepath.Join("generations", filepath.Base(stage)), filepath.Join(root, "pending")); err != nil {
		os.RemoveAll(stage)
		// Another reconciliation may already have prepared this device.
		if errors.Is(err, os.ErrExist) {
			return readDevice(root, host, "pending")
		}
		return DeviceKey{}, err
	}
	return readDevice(root, host, "pending")
}

func deviceGeneration(root, selector string) (string, error) {
	target, err := os.Readlink(filepath.Join(root, selector))
	if err != nil {
		return "", err
	}
	if filepath.Dir(target) != "generations" || !strings.HasPrefix(filepath.Base(target), "key-") || filepath.Clean(target) != target {
		return "", errors.New("unmanaged device key selector")
	}
	path := filepath.Join(root, target)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return "", errors.New("unmanaged device key generation")
	}
	return path, nil
}

func readDevice(root, host, selector string) (DeviceKey, error) {
	path, err := deviceGeneration(root, selector)
	if err != nil {
		return DeviceKey{}, err
	}
	for name, mode := range map[string]os.FileMode{"id_ed25519": 0o600, "id_ed25519.pub": 0o644} {
		info, err := os.Lstat(filepath.Join(path, name))
		if err != nil {
			return DeviceKey{}, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			return DeviceKey{}, errors.New("device key has unexpected type or permissions")
		}
	}
	privateRaw, err := os.ReadFile(filepath.Join(path, "id_ed25519"))
	if err != nil {
		return DeviceKey{}, err
	}
	private, err := ssh.ParseRawPrivateKey(privateRaw)
	if err != nil {
		return DeviceKey{}, errors.New("invalid device private key")
	}
	public, err := publicOf(private)
	if err != nil || public.Type() != ssh.KeyAlgoED25519 {
		return DeviceKey{}, errors.New("device key must be Ed25519")
	}
	raw, err := os.ReadFile(filepath.Join(path, "id_ed25519.pub"))
	if err != nil || string(raw) != string(ssh.MarshalAuthorizedKey(public)) {
		return DeviceKey{}, errors.New("device public key differs from private key")
	}
	return DeviceKey{Host: host, PublicKey: string(raw), Fingerprint: ssh.FingerprintSHA256(public)}, nil
}

// activation retains only public predecessor metadata across a lost CLI result.
type activation struct {
	Previous           DeviceKey `json:"previous"`
	PreviousGeneration string    `json:"previous_generation"`
}

func activateDevice(root, expected string) error {
	pending, err := readDevice(root, filepath.Base(root), "pending")
	if err != nil {
		return err
	}
	if expected != "" && pending.Fingerprint != expected {
		return errors.New("prepared device key fingerprint differs")
	}
	pendingPath, err := deviceGeneration(root, "pending")
	if err != nil {
		return err
	}
	old, oldErr := readDevice(root, filepath.Base(root), "current")
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return oldErr
	}
	if oldErr == nil {
		previousPath, err := deviceGeneration(root, "current")
		if err != nil {
			return err
		}
		record, _ := json.Marshal(activation{Previous: old, PreviousGeneration: filepath.Base(previousPath)})
		if err := atomicWrite(filepath.Join(pendingPath, "activation.json"), record, 0600); err != nil {
			return err
		}
	}
	if err := os.Rename(filepath.Join(root, "pending"), filepath.Join(root, "current")); err != nil {
		return err
	}
	if oldErr == nil {
		_, err = finishDeviceActivation(root)
		return err
	}
	return nil
}

func finishDeviceActivation(root string) (DeviceKey, error) {
	current, err := deviceGeneration(root, "current")
	if err != nil {
		return DeviceKey{}, err
	}
	body, err := os.ReadFile(filepath.Join(current, "activation.json"))
	if err != nil {
		return DeviceKey{}, err
	}
	var record activation
	if err := json.Unmarshal(body, &record); err != nil {
		return DeviceKey{}, err
	}
	name := record.PreviousGeneration
	if !strings.HasPrefix(name, "key-") || filepath.Base(name) != name || name == filepath.Base(current) {
		return DeviceKey{}, errors.New("invalid previous device key generation")
	}
	if err := os.RemoveAll(filepath.Join(root, "generations", name)); err != nil {
		return DeviceKey{}, err
	}
	return record.Previous, nil
}

// Reconciliation and CLI rotations share an executor-local lock. It releases
// on process exit, including an interrupted selector change.
func withDeviceLock(home string, fn func() error) error {
	path := filepath.Join(Root(home), ".device-key.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("unmanaged device credential lock")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func pruneDeviceKeys(home string, devices map[string]string) error {
	return withDeviceLock(home, func() error { return pruneDeviceKeysLocked(home, devices) })
}
func pruneDeviceKeysLocked(home string, devices map[string]string) error {
	root := filepath.Join(Root(home), "devices")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, selected := devices[entry.Name()]; selected {
			continue
		}
		path := filepath.Join(root, entry.Name())
		// Root staging contains only an ownership receipt, never key material.
		// A process exit before rename can leave an empty or partial receipt;
		// remove only these known staging paths while holding the device lock.
		if strings.HasPrefix(entry.Name(), ".ssh-root-") && entry.IsDir() {
			children, err := os.ReadDir(path)
			if err != nil {
				return err
			}
			for _, child := range children {
				if child.Name() != receiptName || !child.Type().IsRegular() {
					return fmt.Errorf("unmanaged SSH root staging path %s", child.Name())
				}
			}
			if err := os.RemoveAll(path); err != nil {
				return err
			}
			continue
		}
		if !deviceID.MatchString(entry.Name()) || !entry.IsDir() {
			return fmt.Errorf("unmanaged device key directory %s", entry.Name())
		}
		if err := ensureRoot(path, contract.BindingSSHInfraAdmin); err != nil {
			return err
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}
