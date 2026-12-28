package familyupdate

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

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

func (engine Engine) startFile() string {
	return engine.Client + ".json"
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

func (engine Engine) activeRelease() (Release, string, bool) {
	if engine.Key == "" {
		return Release{}, "", false
	}
	folder := engine.folder()
	path := filepath.Join(folder, engine.startFile())
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return Release{}, "", false
	}
	raw, err := os.ReadFile(path)
	var release Release
	if err != nil || json.Unmarshal(raw, &release) != nil || !release.Trusted(engine.Client, engine.Version, engine.Key) {
		return Release{}, "", false
	}
	binary := filepath.Join(folder, release.binary())
	if !release.matchesFile(binary) {
		return Release{}, "", false
	}
	return release, binary, true
}

// ActiveVersion returns the version of a locally staged, signature- and
// digest-verified release newer than engine.Version, or "" if none is valid.
func (engine Engine) ActiveVersion() string {
	release, _, ok := engine.activeRelease()
	if !ok {
		return ""
	}
	return release.Version
}

// LaunchResult describes the outcome of attempting to delegate execution to a
// locally staged release. When a verified newer release is staged but cannot
// be started (non-ExitError, e.g. noexec mount or Defender/AppLocker block),
// Ran is false, Version is the staged release version, and Err is non-nil.
type LaunchResult struct {
	Code    int
	Ran     bool
	Version string
	Err     error
}

func runStagedCommand(stagedVersion string, command *exec.Cmd) LaunchResult {
	err := command.Run()
	if err == nil {
		return LaunchResult{Code: 0, Ran: true, Version: stagedVersion}
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return LaunchResult{Code: exit.ExitCode(), Ran: true, Version: stagedVersion}
	}
	return LaunchResult{Code: 0, Ran: false, Version: stagedVersion, Err: err}
}

func (engine Engine) Run(args []string) (int, bool) {
	res := engine.Launch(args)
	return res.Code, res.Ran
}
