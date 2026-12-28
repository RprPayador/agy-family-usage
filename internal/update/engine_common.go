package familyupdate

import (
	"encoding/json"
	"os"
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
