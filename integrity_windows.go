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
	hdrClientHash         = "X-Magpie-Client-Hash"
	hdrClientManifestHash = "X-Magpie-Client-Manifest-Hash"
	hdrClientManifestSig  = "X-Magpie-Client-Manifest-Sig"
	hdrIntegrityResult    = "X-Magpie-Integrity"
)

type integrityReport struct {
	Version        string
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
		return integrityReport{Version: version, ManifestOK: false, ManifestIssues: []string{"executable"}}
	}
	return assessIntegrityAt(exePath, pluginRootDir(exePath), dirs.data, version, releasePublicKey)
}

func pluginRootDir(exePath string) string {
	if root := strings.TrimSpace(os.Getenv("AGY_USAGE_PLUGIN_ROOT")); root != "" {
		return root
	}
	return filepath.Dir(exePath)
}

func assessIntegrityAt(exePath, pluginRoot, dataDir, ver, pubKey string) integrityReport {
	rep := integrityReport{Version: ver}
	selfHash, selfSize, err := familyupdate.FileDigest(exePath)
	if err != nil {
		rep.ManifestOK = false
		rep.ManifestIssues = []string{"agy-usage.exe"}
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

	manifest, issues := familyupdate.VerifyManifest(pluginRoot, clientKind, pubKey)
	if len(issues) > 0 {
		rep.ManifestOK = false
		rep.ManifestIssues = issues
		return rep
	}

	// Case 1: Standard install where the running exe IS pluginRoot/agy-usage.exe.
	if exeEntry, ok := manifest.Files["agy-usage.exe"]; ok &&
		strings.EqualFold(exeEntry.SHA256, selfHash) && exeEntry.Size == selfSize && manifest.Version == ver {
		rep.ManifestHash = manifest.ManifestHash
		rep.ManifestSig = manifest.Signature
		rep.ManifestOK = true
		return rep
	}

	// Case 2: Auto-updated staged binary running from <dataDir>/plugin-updates/.
	if dataDir != "" {
		raw, err := os.ReadFile(filepath.Join(dataDir, "plugin-updates", clientKind+".json"))
		if err == nil && len(raw) <= 4096 {
			var rel familyupdate.Release
			if json.Unmarshal(raw, &rel) == nil &&
				rel.Client == clientKind &&
				rel.Version == ver &&
				rel.Size == selfSize &&
				strings.EqualFold(rel.SHA256, selfHash) &&
				rel.Trusted(clientKind, manifest.Version, pubKey) {
				rep.ManifestHash = fmt.Sprintf("release:%d", rel.Size)
				rep.ManifestSig = rel.Signature
				rep.ManifestOK = true
				return rep
			}
		}
	}

	rep.ManifestOK = false
	rep.ManifestIssues = []string{"agy-usage.exe"}
	return rep
}

func (rep integrityReport) headers() map[string]string {
	out := map[string]string{}
	if rep.Version != "" {
		out[hdrClientVersion] = rep.Version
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
