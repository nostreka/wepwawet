package target

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var tetSocketRE = regexp.MustCompile(`^/run/user/[1-9][0-9]*/podman/podman\.sock$`)
var tetContainerIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

type tetContainer struct {
	quiescedContainer
	Name  string `json:"Name"`
	State struct {
		Running bool `json:"Running"`
		Paused  bool `json:"Paused"`
	} `json:"State"`
}

func (c tetContainer) server() bool {
	return strings.TrimPrefix(c.Name, "/") == "tet-omb" && c.Config.Labels["re.nos.tet.role"] == "server"
}

func (c tetContainer) desktop() bool {
	name := strings.TrimPrefix(c.Name, "/")
	return (name == "openmausbot-computer" || strings.HasPrefix(name, "openmausbot-computer-")) &&
		c.Config.Labels["com.openmausbot.local-vm"] == "1" && c.Config.Labels["com.openmausbot.workspace"] == "1"
}

func tetPodman(cfg BrokerConfig, args ...string) ([]byte, error) {
	return cfg.Run(nil, cfg.Podman, append([]string{"--remote", "--url", "unix://" + cfg.TetPodmanSocket}, args...)...)
}

func tetContainers(cfg BrokerConfig) ([]tetContainer, error) {
	raw, err := tetPodman(cfg, "ps", "--all", "--quiet", "--no-trunc")
	if err != nil {
		return nil, errors.New("the Tet Podman runtime did not answer")
	}
	ids := strings.Fields(string(raw))
	if len(ids) == 0 {
		return nil, nil
	}
	for _, id := range ids {
		if !tetContainerIDRE.MatchString(id) {
			return nil, errors.New("the Tet Podman runtime returned an invalid container identity")
		}
	}
	raw, err = tetPodman(cfg, append([]string{"inspect"}, ids...)...)
	var containers []tetContainer
	if err != nil || json.Unmarshal(raw, &containers) != nil || len(containers) != len(ids) {
		return nil, errors.New("the Tet Podman runtime returned an unusable container record")
	}
	for i, container := range containers {
		if container.ID != ids[i] {
			return nil, errors.New("the Tet Podman runtime returned another container identity")
		}
	}
	return containers, nil
}

// Tet's foreground server must remain attached to its host-application
// launcher. Pausing rather than stopping it avoids the launcher's automatic
// restart while the copy is in progress. The copied files form a crash-
// consistent point (including database journals), not an application export.
func tetCaptureSource(request BackupRequest, cfg BrokerConfig) (sourceCapture, error) {
	fail := func(message string) (sourceCapture, error) {
		return sourceCapture{category: CategoryRuntime}, errors.New(message)
	}
	if !tetSocketRE.MatchString(cfg.TetPodmanSocket) || validateBrokerRoot(cfg.TetStateRoot) != nil {
		return sourceCapture{category: CategoryOwnership}, errors.New("the fixed Tet state tree or rootless socket is not configured")
	}
	root := filepath.Join(filepath.Clean(cfg.CaptureRoot), SourceTetState)
	if err := prepareStateDirectory(cfg.CaptureRoot, root); err != nil {
		return sourceCapture{category: CategoryOwnership}, errors.New("the Tet capture directory is unusable")
	}
	journal := filepath.Join(root, "resume.json")
	// A broker killed during a prior copy, or one whose unpause failed, leaves
	// only its own initially running containers here. Resume them before any
	// new point or retained-point retry; never infer ownership from pause state.
	if err := resumeTet(cfg, journal); err != nil {
		return fail(err.Error())
	}
	if err := clearSupersededStagedTrees(root, request.Point); err != nil {
		return fail(err.Error())
	}
	final := filepath.Join(root, request.Point)
	if info, err := os.Lstat(final); err == nil {
		// cp --archive preserves the owner's UID and permissions on this
		// tree. Its root-only parent, not the copied directory's owner,
		// protects the retained bytes from the live Tet user.
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || syncDirectory(root) != nil {
			return fail("the retained Tet point is unusable")
		}
		return sourceCapture{source: captureSource{path: final, sourcePath: root}}, nil
	} else if !os.IsNotExist(err) {
		return fail("the retained Tet point could not be inspected")
	}
	if err := checkStagingSpace(cfg.TetStateRoot, root); err != nil {
		return fail(err.Error())
	}
	staging := filepath.Join(root, "."+request.Point+".tmp")
	if err := os.Mkdir(staging, 0o700); err != nil {
		return fail("the Tet staging directory could not be created")
	}
	defer os.RemoveAll(staging)
	copyErr, resumeErr := freezeTet(cfg, journal, func() error {
		return cfg.StageCopy(cfg.TetStateRoot, staging)
	})
	if resumeErr != nil {
		return fail("the quiesced Tet containers did not resume; retry capture to resume them")
	}
	if copyErr != nil {
		return fail(copyErr.Error())
	}
	if files, _, err := countTree(staging); err != nil || files == 0 {
		return fail("the Tet state copy is unreadable or empty")
	}
	if err := syncStagedTree(cfg, staging); err != nil {
		return fail(err.Error())
	}
	if err := os.Rename(staging, final); err != nil {
		return fail("the Tet state copy could not be committed")
	}
	if err := syncDirectory(root); err != nil {
		return fail("the Tet state copy was not durably committed")
	}
	return sourceCapture{source: captureSource{path: final, sourcePath: root}}, nil
}

func freezeTet(cfg BrokerConfig, journal string, copyState func() error) (workErr, resumeErr error) {
	defer func() { resumeErr = resumeTet(cfg, journal) }()
	var frozen []string
	pause := func(container tetContainer) error {
		if !container.State.Running || container.State.Paused {
			return nil
		}
		// Persist the obligation before pause: even a command that reports an
		// error may already have frozen the container on the other side.
		frozen = append(frozen, container.ID)
		if err := recordTetResume(journal, frozen); err != nil {
			return errors.New("the Tet resume obligation could not be recorded")
		}
		if _, err := tetPodman(cfg, "pause", container.ID); err != nil {
			return errors.New("a Tet container could not be paused")
		}
		return nil
	}
	containers, err := tetContainers(cfg)
	if err != nil {
		return err, nil
	}
	foundServer := false
	for _, container := range containers {
		if container.server() {
			foundServer = true
			if err := pause(container); err != nil {
				return err, nil
			}
		}
	}
	if !foundServer {
		return errors.New("the owned Tet server container is absent"), nil
	}
	// Discover desktops after the server cannot create any more of them.
	containers, err = tetContainers(cfg)
	if err != nil {
		return err, nil
	}
	for _, container := range containers {
		if container.desktop() {
			if err := pause(container); err != nil {
				return err, nil
			}
		}
	}
	containers, err = tetContainers(cfg)
	if err != nil {
		return err, nil
	}
	for _, container := range containers {
		if container.State.Running && !container.State.Paused &&
			(container.server() || container.desktop() || container.writes("", cfg.TetStateRoot)) {
			return errors.New("an unquiesced container can write Tet state"), nil
		}
	}
	return copyState(), nil
}

func recordTetResume(path string, ids []string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".resume-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	body, _ := json.Marshal(ids)
	_, writeErr := file.Write(body)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func resumeTet(cfg BrokerConfig, journal string) error {
	info, err := os.Lstat(journal)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > brokerRequestLimit {
		return errors.New("the Tet resume record is unusable")
	}
	body, err := os.ReadFile(journal)
	var ids []string
	if err != nil || json.Unmarshal(body, &ids) != nil {
		return errors.New("the Tet resume record could not be read")
	}
	containers, err := tetContainers(cfg)
	if err != nil {
		return err
	}
	var resumeErr error
	// Desktops resume before the server that manages them.
	for i := len(ids) - 1; i >= 0; i-- {
		if !tetContainerIDRE.MatchString(ids[i]) {
			return errors.New("the Tet resume record contains an invalid identity")
		}
		for _, container := range containers {
			if container.ID != ids[i] {
				continue
			}
			if !container.server() && !container.desktop() {
				resumeErr = errors.New("a recorded Tet container no longer has its ownership labels")
			} else if container.State.Paused {
				if _, err := tetPodman(cfg, "unpause", container.ID); err != nil {
					resumeErr = errors.New("a quiesced Tet container could not be resumed")
				}
			}
		}
	}
	if resumeErr != nil {
		return resumeErr
	}
	if err := os.Remove(journal); err != nil {
		return errors.New("the Tet resume record could not be released")
	}
	return syncDirectory(filepath.Dir(journal))
}
