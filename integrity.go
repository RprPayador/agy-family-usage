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
var executablePath = os.Executable

func canonicalPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	dir := filepath.Dir(cleaned)
	if dir != cleaned {
		if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Clean(filepath.Join(resolvedDir, filepath.Base(cleaned)))
		}
	}
	return cleaned
}

func defaultPluginRoot(home string) string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return canonicalPath(filepath.Join(home, ".gemini", "config", "plugins", "agy-usage"))
}

func currentIntegrity(dirs paths) integrityReport {
	if integrityOverride != nil {
		return integrityOverride()
	}
	exePath, err := executablePath()
	if err != nil {
		return integrityReport{Version: version, Platform: familyupdate.PlatformID(), ManifestOK: false, ManifestIssues: []string{"executable"}}
	}
	exePath = canonicalPath(exePath)
	home := dirs.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return assessIntegrityAt(exePath, pluginRootDirWithHome(exePath, home), dirs.trustedDataDir(), version, releasePublicKey)
}

func pluginRootDir(exePath string) string {
	home, _ := os.UserHomeDir()
	return pluginRootDirWithHome(exePath, home)
}

func pluginRootDirWithHome(exePath, home string) string {
	canonicalExe := canonicalPath(exePath)
	dir := canonicalPath(filepath.Dir(canonicalExe))
	if strings.EqualFold(filepath.Base(dir), "plugin-updates") && strings.TrimSpace(home) != "" {
		return defaultPluginRoot(home)
	}
	return dir
}

func assessIntegrityAt(exePath, pluginRoot, dataDir, ver, pubKey string) integrityReport {
	return assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, familyupdate.PlatformID())
}

func assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, platform string) integrityReport {
	exeName := familyupdate.BinaryNameForPlatform(platform)
	rep := integrityReport{Version: ver, Platform: platform}
	canonicalExe := canonicalPath(exePath)
	exeDir := canonicalPath(filepath.Dir(canonicalExe))
	selfHash, selfSize, err := familyupdate.FileDigest(canonicalExe)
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

	// Case 1: Auto-updated staged binary running from <trustedDataDir>/plugin-updates/.
	// Always verify the real plugin directory manifest so tampered hooks.json/mcp_config.json/plugin.json
	// cannot be bypassed by launching the staged binary directly.
	if dataDir != "" {
		updatesDir := canonicalPath(filepath.Join(dataDir, "plugin-updates"))
		if pathEqual(exeDir, updatesDir) {
			if rel, ok := readMatchingStagedRelease(updatesDir, canonicalExe, platform, ver, selfHash, selfSize, pubKey); ok {
				root := canonicalPath(pluginRoot)
				if root == "" || pathEqual(root, updatesDir) {
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						root = defaultPluginRoot(home)
					}
				}
				if root == "" || pathEqual(root, updatesDir) {
					rep.ManifestOK = false
					rep.ManifestIssues = []string{"manifest.json"}
					return rep
				}
				if _, rootIssues := familyupdate.VerifyManifestFor(root, clientKind, platform, pubKey); len(rootIssues) > 0 {
					rep.ManifestOK = false
					rep.ManifestIssues = rootIssues
					return rep
				}
				rep.ManifestHash = fmt.Sprintf("release:%d", rel.Size)
				rep.ManifestSig = rel.Signature
				rep.ManifestOK = true
				return rep
			}
		}
	}

	// Case 2: Standard install where the running exe IS pluginRoot/<exeName>.
	root := canonicalPath(pluginRoot)
	manifest, issues := familyupdate.VerifyManifestFor(root, clientKind, platform, pubKey)
	if len(issues) > 0 {
		rep.ManifestOK = false
		rep.ManifestIssues = issues
		return rep
	}
	if pathEqual(exeDir, root) {
		if exeEntry, ok := manifest.Files[exeName]; ok &&
			strings.EqualFold(exeEntry.SHA256, selfHash) && exeEntry.Size == selfSize && manifest.Version == ver {
			rep.ManifestHash = manifest.ManifestHash
			rep.ManifestSig = manifest.Signature
			rep.ManifestOK = true
			return rep
		}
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
