package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func seedSignedPlatformDir(t *testing.T, ver, platform string, priv ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	binName := familyupdate.BinaryNameForPlatform(platform)
	files := map[string]string{
		binName:           "official-signed-" + platform + "-" + ver,
		"hooks.json":      `{"agy-family-usage":{"SessionStart":[]}}`,
		"mcp_config.json": `{"mcpServers":{}}`,
		"plugin.json":     `{"name":"agy-usage","version":"` + ver + `"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := familyupdate.SignManifestFor(dir, clientKind, ver, platform, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAssessIntegrityAtForMacOS(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	for _, platform := range []string{"darwin-arm64", "darwin-amd64"} {
		dir := seedSignedPlatformDir(t, "0.4.16", platform, priv)
		exe := filepath.Join(dir, "agy-usage")

		rep := assessIntegrityAtFor(exe, dir, "", "0.4.16", pubHex, platform)
		if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
			t.Fatalf("%s valid integrity failed: %+v", platform, rep)
		}
		hdrs := rep.headers()
		if hdrs[hdrClientPlatform] != platform || hdrs[hdrClientVersion] != "0.4.16" ||
			len(hdrs[hdrClientHash]) != 64 || len(hdrs[hdrClientManifestHash]) != 64 || len(hdrs[hdrClientManifestSig]) != 128 {
			t.Fatalf("%s unexpected headers: %+v", platform, hdrs)
		}

		// Cross-arch mismatch must be rejected.
		wrongArch := "darwin-amd64"
		if platform == wrongArch {
			wrongArch = "darwin-arm64"
		}
		cross := assessIntegrityAtFor(exe, dir, "", "0.4.16", pubHex, wrongArch)
		if cross.ManifestOK {
			t.Fatalf("%s manifest erroneously accepted for %s", platform, wrongArch)
		}

		// Staged auto-update binary running from plugin-updates/ verifies cleanly.
		dataDir := t.TempDir()
		updDir := filepath.Join(dataDir, "plugin-updates")
		if err := os.MkdirAll(updDir, 0700); err != nil {
			t.Fatal(err)
		}
		stagedPath := filepath.Join(updDir, "agy-0.4.17")
		if err := os.WriteFile(stagedPath, []byte("official-signed-"+platform+"-0.4.17"), 0755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := familyupdate.DescribeFor(platform, clientKind, "0.4.17", f, priv)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		relRaw, _ := json.Marshal(rel)
		if err := os.WriteFile(filepath.Join(updDir, "agy.json"), relRaw, 0600); err != nil {
			t.Fatal(err)
		}
		staged := assessIntegrityAtFor(stagedPath, dir, dataDir, "0.4.17", pubHex, platform)
		if !staged.ManifestOK || staged.Platform != platform || staged.ManifestSig != rel.Signature || staged.BinaryHash != rel.SHA256 {
			t.Fatalf("%s staged update failed: %+v", platform, staged)
		}

		// Tampering hooks.json in pluginRoot invalidates staged update check too.
		if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		tampered := assessIntegrityAtFor(stagedPath, dir, dataDir, "0.4.17", pubHex, platform)
		if tampered.ManifestOK || !slices.Contains(tampered.ManifestIssues, "hooks.json") {
			t.Fatalf("%s expected hooks.json tamper failure, got %+v", platform, tampered)
		}

		// Direct execution from plugin-updates/ (pluginRoot == updatesDir) must also enforce real plugin manifest.
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		directMissing := assessIntegrityAtFor(stagedPath, updDir, dataDir, "0.4.17", pubHex, platform)
		if directMissing.ManifestOK || !slices.Contains(directMissing.ManifestIssues, "manifest.json") {
			t.Fatalf("%s direct staged execution without real manifest must fail, got %+v", platform, directMissing)
		}
	}
}

func TestCliDirsIncludesDotOrcaAndRoamingAgySessions(t *testing.T) {
	home := t.TempDir()
	roaming := filepath.Join(home, "Library", "Application Support")
	dotOrcaSlot := filepath.Join(home, ".orca", "agy-sessions", "slot-dot-orca")
	roamingOrcaSlot := filepath.Join(roaming, "orca", "agy-sessions", "slot-app-support")
	for _, dir := range []string{dotOrcaSlot, roamingOrcaSlot} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	dirs := paths{home: home, roaming: roaming, local: roaming, data: filepath.Join(roaming, "agy-family-usage")}
	got := dirs.cliDirs()
	if !slices.Contains(got, dotOrcaSlot) {
		t.Fatalf("cliDirs missing ~/.orca/agy-sessions slot: %v", got)
	}
	if !slices.Contains(got, roamingOrcaSlot) {
		t.Fatalf("cliDirs missing Application Support/orca/agy-sessions slot: %v", got)
	}
}
