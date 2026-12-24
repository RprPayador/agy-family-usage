//go:build darwin || linux

package familyupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const Restart = 75

type Engine struct {
	Data, Client, Version, Key string
}

func (engine Engine) folder() string {
	return filepath.Join(engine.Data, "plugin-updates")
}

func (release Release) binary() string {
	return release.Client + "-" + release.Version + "-" + release.SHA256[:16] + ReleaseExtForPlatform(release.effectivePlatform())
}

func (release Release) descriptor() string {
	return release.Client + "-" + release.Version + "-" + release.SHA256[:16] + ".json"
}

func hideBundleWindow(_ *exec.Cmd) {}

func (engine Engine) startFile() string {
	return engine.Client + ".json"
}

func prepareExecutable(ctx context.Context, path string) error {
	if err := os.Chmod(path, 0755); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		// Best-effort removal of Gatekeeper quarantine attribute if present.
		_ = exec.CommandContext(ctx, "xattr", "-d", "com.apple.quarantine", path).Run()
	}
	return nil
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
		if err := writeBesideMode(folder, name, data, 0755); err != nil {
			return err
		}
	}
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := prepareExecutable(probe, binary); err != nil {
		return err
	}
	command := exec.CommandContext(probe, binary, "--update-version")
	command.Dir = folder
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

func (release Release) matchesFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != release.Size {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	return release.matches(file)
}

func (engine Engine) Run(args []string) (int, bool) {
	if engine.Key == "" {
		return 0, false
	}
	folder := engine.folder()
	path := filepath.Join(folder, engine.startFile())
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return 0, false
	}
	raw, err := os.ReadFile(path)
	var release Release
	if err != nil || json.Unmarshal(raw, &release) != nil || !release.Trusted(engine.Client, engine.Version, engine.Key) {
		return 0, false
	}
	binary := filepath.Join(folder, release.binary())
	if !release.matchesFile(binary) {
		return 0, false
	}
	_ = os.Chmod(binary, 0755)
	command := exec.Command(binary, args...)
	command.Dir = folder
	command.Env = append(os.Environ(), "AGY_USAGE_PLUGIN_ROOT="+pluginRootFromExe())
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), true
	}
	return 0, err == nil
}

func pluginRootFromExe() string {
	if existing := strings.TrimSpace(os.Getenv("AGY_USAGE_PLUGIN_ROOT")); existing != "" {
		return existing
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}
