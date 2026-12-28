package familyupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	Restart        = 75
	createNoWindow = 0x08000000
)

func hideBundleWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

func (engine Engine) Install(ctx context.Context, release Release, data []byte) error {
	if !release.Trusted(engine.Client, engine.Version, engine.Key) || !release.matches(bytes.NewReader(data)) {
		return errRelease
	}
	folder := engine.folder()
	if err := os.MkdirAll(folder, 0700); err != nil {
		return err
	}
	name := release.binary()
	binary := filepath.Join(folder, name)
	if !release.matchesFile(binary) {
		if err := writeBeside(folder, name, data); err != nil {
			return err
		}
	}
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	command := exec.CommandContext(probe, binary, "--update-version")
	command.Dir = folder
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	output, err := command.Output()
	if err != nil || strings.TrimSpace(string(output)) != release.Version {
		return errRelease
	}
	descriptor, err := json.Marshal(release)
	if err != nil {
		return err
	}
	if err := writeBeside(folder, release.descriptor(), descriptor); err != nil {
		return err
	}
	return writeBeside(folder, engine.startFile(), descriptor)
}

func (engine Engine) Run(args []string) (int, bool) {
	_, binary, ok := engine.activeRelease()
	if !ok {
		return 0, false
	}
	folder := engine.folder()
	command := exec.Command(binary, args...)
	command.Dir = folder
	command.Env = sanitizedChildEnv(os.Environ(), pluginRootFromExe(), true)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), true
	}
	return 0, err == nil
}
