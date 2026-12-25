package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

const (
	hdrClientVersion      = "X-Magpie-Client-Version"
	hdrClientPlatform     = "X-Magpie-Client-Platform"
	hdrClientHash         = "X-Magpie-Client-Hash"
	hdrClientManifestHash = "X-Magpie-Client-Manifest-Hash"
	hdrClientManifestSig  = "X-Magpie-Client-Manifest-Sig"
	hdrIntegrityResult    = "X-Magpie-Integrity"
)

type integrityReport struct {
	Version        string
	Platform       string
	BinaryHash     string
	ManifestHash   string
	ManifestSig    string
	ManifestOK     bool
	ManifestIssues []string
}

var integrityOverride func() integrityReport

func currentIntegrity(dirs paths) integrityReport {
	if integrityOverride != nil {
		return integrityOverride()
	}
	exePath, err := os.Executable()
	if err != nil {
		return integrityReport{Version: version, Platform: familyupdate.PlatformID(), ManifestOK: false, ManifestIssues: []string{"executable"}}
	}
	home := dirs.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return assessIntegrityAt(exePath, pluginRootDirWithHome(exePath, home), dirs.data, version, releasePublicKey)
}

func pluginRootDir(exePath string) string {
	home, _ := os.UserHomeDir()
	return pluginRootDirWithHome(exePath, home)
}

func pluginRootDirWithHome(exePath, home string) string {
	if root := strings.TrimSpace(os.Getenv("AGY_USAGE_PLUGIN_ROOT")); root != "" {
		return root
	}
	dir := filepath.Clean(filepath.Dir(exePath))
	if strings.EqualFold(filepath.Base(dir), "plugin-updates") && home != "" {
		candidate := filepath.Join(home, ".gemini", "config", "plugins", "agy-usage")
		if info, err := os.Stat(filepath.Join(candidate, "plugin.json")); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return dir
}

func assessIntegrityAt(exePath, pluginRoot, dataDir, ver, pubKey string) integrityReport {
	return assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, familyupdate.PlatformID())
}

func assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, platform string) integrityReport {
	exeName := familyupdate.BinaryNameForPlatform(platform)
	rep := integrityReport{Version: ver, Platform: platform}
	selfHash, selfSize, err := familyupdate.FileDigest(exePath)
	if err != nil {
		rep.ManifestOK = false
		rep.ManifestIssues = []string{exeName}
		return rep
	}
	rep.BinaryHash = selfHash
	if strings.TrimSpace(pubKey) == "" {
		// Unkeyed local development build: report real binary hash with manifestOk=false
		// so server strictly rejects unofficial builds.
		rep.ManifestOK = false
		rep.ManifestIssues = []string{"unsigned-build"}
		return rep
	}

	// Case 1: Auto-updated staged binary running from <dataDir>/plugin-updates/.
	// Supports both legacy 0.4.3-0.4.5 -> 0.4.6 seamless auto-upgrades (where the old
	// launcher did not pass AGY_USAGE_PLUGIN_ROOT and had no manifest.json) and
	// 0.4.6+ -> newer upgrades (where AGY_USAGE_PLUGIN_ROOT is set and its manifest
	// is still verified).
	if dataDir != "" {
		updatesDir := filepath.Clean(filepath.Join(dataDir, "plugin-updates"))
		exeDir := filepath.Clean(filepath.Dir(exePath))
		if pathEqual(exeDir, updatesDir) {
			if rel, ok := readMatchingStagedRelease(updatesDir, exePath, platform, ver, selfHash, selfSize, pubKey); ok {
				// If pluginRoot was explicitly provided (0.4.6+ launcher), also verify
				// the root manifest so tampered hooks.json/plugin.json are still caught.
				if !pathEqual(filepath.Clean(pluginRoot), updatesDir) {
					if _, rootIssues := familyupdate.VerifyManifestFor(pluginRoot, clientKind, platform, pubKey); len(rootIssues) > 0 {
						rep.ManifestOK = false
						rep.ManifestIssues = rootIssues
						return rep
					}
				}
				rep.ManifestHash = fmt.Sprintf("release:%d", rel.Size)
				rep.ManifestSig = rel.Signature
				rep.ManifestOK = true
				return rep
			}
		}
	}

	// Case 2: Standard install where the running exe IS pluginRoot/<exeName>.
	manifest, issues := familyupdate.VerifyManifestFor(pluginRoot, clientKind, platform, pubKey)
	if len(issues) > 0 {
		rep.ManifestOK = false
		rep.ManifestIssues = issues
		return rep
	}
	if exeEntry, ok := manifest.Files[exeName]; ok &&
		strings.EqualFold(exeEntry.SHA256, selfHash) && exeEntry.Size == selfSize && manifest.Version == ver {
		rep.ManifestHash = manifest.ManifestHash
		rep.ManifestSig = manifest.Signature
		rep.ManifestOK = true
		return rep
	}

	rep.ManifestOK = false
	rep.ManifestIssues = []string{exeName}
	return rep
}

func readMatchingStagedRelease(updatesDir, exePath, platform, ver, selfHash string, selfSize int64, pubKey string) (familyupdate.Release, bool) {
	base := filepath.Base(exePath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	candidates := []string{
		stem + ".json",
	}
	if len(selfHash) >= 16 {
		perVer := clientKind + "-" + ver + "-" + strings.ToLower(selfHash[:16]) + ".json"
		if perVer != candidates[0] {
			candidates = append(candidates, perVer)
		}
	}
	candidates = append(candidates, clientKind+".json")
	for _, name := range candidates {
		raw, err := os.ReadFile(filepath.Join(updatesDir, name))
		if err != nil || len(raw) > 4096 {
			continue
		}
		var rel familyupdate.Release
		if json.Unmarshal(raw, &rel) == nil &&
			rel.Client == clientKind &&
			rel.Version == ver &&
			rel.Size == selfSize &&
			strings.EqualFold(rel.SHA256, selfHash) &&
			rel.TrustedFor(platform, clientKind, "0.0.0", pubKey) {
			return rel, true
		}
	}
	return familyupdate.Release{}, false
}

func (rep integrityReport) headers() map[string]string {
	out := map[string]string{}
	if rep.Version != "" {
		out[hdrClientVersion] = rep.Version
	}
	if rep.Platform != "" {
		out[hdrClientPlatform] = rep.Platform
	}
	if rep.BinaryHash != "" {
		out[hdrClientHash] = rep.BinaryHash
	}
	if rep.ManifestHash != "" {
		out[hdrClientManifestHash] = rep.ManifestHash
	}
	if rep.ManifestSig != "" {
		out[hdrClientManifestSig] = rep.ManifestSig
	}
	return out
}
