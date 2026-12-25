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

func seedSignedPluginDirAt(t *testing.T, dir, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exeName := familyupdate.BinaryName()
	files := map[string]string{
		exeName:           "official-signed-binary-" + ver,
		"hooks.json":      `{"agy-family-usage":{"SessionStart":[]}}`,
		"mcp_config.json": `{"mcpServers":{}}`,
		"plugin.json":     `{"name":"agy-usage","version":"` + ver + `"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := familyupdate.SignManifest(dir, clientKind, ver, priv)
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

func seedSignedPluginDir(t *testing.T, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	return seedSignedPluginDirAt(t, t.TempDir(), ver, priv)
}

func seedStagedRelease(t *testing.T, updDir, ver string, priv ed25519.PrivateKey) (string, familyupdate.Release) {
	t.Helper()
	if err := os.MkdirAll(updDir, 0700); err != nil {
		t.Fatal(err)
	}
	ext := familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID())
	stagedPayload := []byte("official-signed-binary-" + ver)
	stagedPath := filepath.Join(updDir, "agy-"+ver+ext)
	if err := os.WriteFile(stagedPath, stagedPayload, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := familyupdate.Describe(clientKind, ver, f, priv)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	relRaw, _ := json.Marshal(rel)
	if err := os.WriteFile(filepath.Join(updDir, "agy.json"), relRaw, 0600); err != nil {
		t.Fatal(err)
	}
	return stagedPath, rel
}

func TestIntegrityValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()
	ext := familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID())

	// Isolate HOME/USERPROFILE so defaultPluginRoot lookups never touch host files.
	isolatedHome := t.TempDir()
	t.Setenv("HOME", isolatedHome)
	t.Setenv("USERPROFILE", isolatedHome)

	dir := seedSignedPluginDir(t, "0.4.6", priv)
	exe := filepath.Join(dir, exeName)

	// 1. Valid signed install passes and populates all headers.
	rep := assessIntegrityAt(exe, dir, "", "0.4.6", pubHex)
	if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
		t.Fatalf("expected valid integrity, got %+v", rep)
	}
	hdrs := rep.headers()
	if hdrs[hdrClientVersion] != "0.4.6" || len(hdrs[hdrClientHash]) != 64 || len(hdrs[hdrClientManifestHash]) != 64 || len(hdrs[hdrClientManifestSig]) != 128 {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}

	// 2. Tampering hooks.json on disk is caught immediately.
	if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	tamperedHooks := assessIntegrityAt(exe, dir, "", "0.4.6", pubHex)
	if tamperedHooks.ManifestOK || !slices.Contains(tamperedHooks.ManifestIssues, "hooks.json") {
		t.Fatalf("expected hooks.json tamper detection, got %+v", tamperedHooks)
	}

	// 3. Mismatched binary hash is caught immediately.
	dir2 := seedSignedPluginDir(t, "0.4.6", priv)
	otherExe := filepath.Join(t.TempDir(), "custom-"+exeName)
	if err := os.WriteFile(otherExe, []byte("custom-modified-binary"), 0600); err != nil {
		t.Fatal(err)
	}
	mismatch := assessIntegrityAt(otherExe, dir2, "", "0.4.6", pubHex)
	if mismatch.ManifestOK || !slices.Contains(mismatch.ManifestIssues, exeName) {
		t.Fatalf("expected binary mismatch detection, got %+v", mismatch)
	}

	// 4. Staged auto-update binary (0.4.7) running from plugin-updates/ verifies via signed Release + plugin-root manifest.
	dataDir := t.TempDir()
	updDir := filepath.Join(dataDir, "plugin-updates")
	stagedPath, rel := seedStagedRelease(t, updDir, "0.4.7", priv)
	staged := assessIntegrityAt(stagedPath, dir2, dataDir, "0.4.7", pubHex)
	if !staged.ManifestOK || staged.ManifestSig != rel.Signature || staged.BinaryHash != rel.SHA256 {
		t.Fatalf("expected staged update verification to pass, got %+v", staged)
	}

	// 5. Direct execution from plugin-updates/ (pluginRoot == updatesDir) MUST NOT skip manifest verification.
	// Without a valid manifest at ~/.gemini/config/plugins/agy-usage, it must fail.
	directMissing := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if directMissing.ManifestOK || !slices.Contains(directMissing.ManifestIssues, "manifest.json") {
		t.Fatalf("expected missing real plugin manifest to fail, got %+v", directMissing)
	}

	// Once ~/.gemini/config/plugins/agy-usage has a valid signed manifest, direct execution verifies it and passes.
	realPluginRoot := filepath.Join(isolatedHome, ".gemini", "config", "plugins", "agy-usage")
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.6", priv)
	directValid := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if !directValid.ManifestOK || directValid.ManifestSig != rel.Signature || directValid.BinaryHash != rel.SHA256 {
		t.Fatalf("expected direct staged execution with valid real plugin root to pass, got %+v", directValid)
	}

	// Tampering hooks.json in ~/.gemini/config/plugins/agy-usage must be caught even when pluginRoot == updatesDir.
	if err := os.WriteFile(filepath.Join(realPluginRoot, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	directTampered := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if directTampered.ManifestOK || !slices.Contains(directTampered.ManifestIssues, "hooks.json") {
		t.Fatalf("expected direct staged execution to catch tampered hooks.json, got %+v", directTampered)
	}

	// 6. Per-version descriptor keeps running older staged binary verified even after agy.json advances to newer version.
	oldBinPath := filepath.Join(updDir, "agy-0.4.16-placeholder"+ext)
	if err := os.WriteFile(oldBinPath, []byte("official-signed-binary-0.4.16"), 0600); err != nil {
		t.Fatal(err)
	}
	fOld, _ := os.Open(oldBinPath)
	relOld, err := familyupdate.Describe(clientKind, "0.4.16", fOld, priv)
	fOld.Close()
	if err != nil {
		t.Fatal(err)
	}
	perVerName := clientKind + "-0.4.16-" + relOld.SHA256[:16] + ".json"
	perVerBin := filepath.Join(updDir, clientKind+"-0.4.16-"+relOld.SHA256[:16]+ext)
	if err := os.Rename(oldBinPath, perVerBin); err != nil {
		t.Fatal(err)
	}
	relOldRaw, _ := json.Marshal(relOld)
	if err := os.WriteFile(filepath.Join(updDir, perVerName), relOldRaw, 0600); err != nil {
		t.Fatal(err)
	}
	// agy.json already points to 0.4.7 (or any newer release), NOT 0.4.16!
	oldStaged := assessIntegrityAt(perVerBin, dir2, dataDir, "0.4.16", pubHex)
	if !oldStaged.ManifestOK || oldStaged.ManifestSig != relOld.Signature || oldStaged.BinaryHash != relOld.SHA256 {
		t.Fatalf("expected per-version descriptor to verify 0.4.16 despite agy.json pointing elsewhere, got %+v", oldStaged)
	}

	// 7. Without matching per-version descriptor, a staged binary MUST NOT borrow another release's agy.json signature.
	if err := os.Remove(filepath.Join(updDir, perVerName)); err != nil {
		t.Fatal(err)
	}
	noBorrow := assessIntegrityAt(perVerBin, dir2, dataDir, "0.4.16", pubHex)
	if noBorrow.ManifestOK || noBorrow.ManifestSig != "" {
		t.Fatalf("expected mismatched agy.json signature NOT to be borrowed, got %+v", noBorrow)
	}
}

func TestPluginRootDirIgnoresEnvAndResolvesRealRoot(t *testing.T) {
	home := t.TempDir()
	defaultRoot := defaultPluginRoot(home)
	updatesDir := filepath.Join(t.TempDir(), "agy-family-usage", "plugin-updates")
	stagedExe := filepath.Join(updatesDir, "agy-0.4.19"+familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID()))

	// 1. External AGY_USAGE_PLUGIN_ROOT MUST be ignored.
	customEnv := filepath.Join(t.TempDir(), "decoy-root")
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", customEnv)
	if got := pluginRootDirWithHome(stagedExe, home); !pathEqual(got, defaultRoot) {
		t.Fatalf("plugin-updates exe must resolve to defaultRoot %q even with AGY_USAGE_PLUGIN_ROOT set, got %q", defaultRoot, got)
	}

	// 2. Non-plugin-updates directory also ignores AGY_USAGE_PLUGIN_ROOT and returns canonical exe directory.
	customInstall := filepath.Join(t.TempDir(), "my-agy-usage")
	if err := os.MkdirAll(customInstall, 0700); err != nil {
		t.Fatal(err)
	}
	customExe := filepath.Join(customInstall, familyupdate.BinaryName())
	if got := pluginRootDirWithHome(customExe, home); !pathEqual(got, canonicalPath(customInstall)) {
		t.Fatalf("non-updates exe expected %q, got %q", canonicalPath(customInstall), got)
	}

	// 3. Running from plugin-updates/ with empty home falls back to updatesDir (which assessIntegrityAtFor rejects).
	if got := pluginRootDirWithHome(stagedExe, ""); !pathEqual(got, canonicalPath(updatesDir)) {
		t.Fatalf("empty home expected %q, got %q", canonicalPath(updatesDir), got)
	}
}

func TestCurrentIntegrityBlocksEnvBypassAndDataDirRedirection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()

	origExec := executablePath
	origVer := version
	origKey := releasePublicKey
	origOverride := integrityOverride
	t.Cleanup(func() {
		executablePath = origExec
		version = origVer
		releasePublicKey = origKey
		integrityOverride = origOverride
	})
	integrityOverride = nil
	releasePublicKey = pubHex

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	realPluginRoot := filepath.Join(home, ".gemini", "config", "plugins", "agy-usage")
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.20", priv)
	decoyPluginRoot := seedSignedPluginDir(t, "0.4.20", priv)

	defaultData := filepath.Join(t.TempDir(), "default-data")
	fakeData := filepath.Join(t.TempDir(), "fake-data")
	dirs := paths{home: home, data: fakeData, defaultData: defaultData}

	// Tamper hooks.json in real plugin directory while pointing AGY_USAGE_PLUGIN_ROOT to clean decoy.
	if err := os.WriteFile(filepath.Join(realPluginRoot, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", decoyPluginRoot)

	// 1. Standard install: currentIntegrity ignores AGY_USAGE_PLUGIN_ROOT and catches tampered hooks.json.
	version = "0.4.20"
	executablePath = func() (string, error) { return filepath.Join(realPluginRoot, exeName), nil }
	rep := currentIntegrity(dirs)
	if rep.ManifestOK || !slices.Contains(rep.ManifestIssues, "hooks.json") {
		t.Fatalf("standard install with AGY_USAGE_PLUGIN_ROOT decoy should fail on hooks.json, got %+v", rep)
	}

	// 2. Trusted plugin-updates binary: currentIntegrity still verifies real plugin dir and catches hooks.json.
	trustedStagedPath, _ := seedStagedRelease(t, filepath.Join(defaultData, "plugin-updates"), "0.4.21", priv)
	version = "0.4.21"
	executablePath = func() (string, error) { return trustedStagedPath, nil }
	repStaged := currentIntegrity(dirs)
	if repStaged.ManifestOK || !slices.Contains(repStaged.ManifestIssues, "hooks.json") {
		t.Fatalf("staged binary with tampered real hooks.json should fail, got %+v", repStaged)
	}

	// 3. Restore clean real plugin dir: trusted staged binary now passes with release:<size> header.
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.20", priv)
	repStagedOK := currentIntegrity(dirs)
	if !repStagedOK.ManifestOK || len(repStagedOK.ManifestIssues) != 0 {
		t.Fatalf("expected valid staged binary with clean real plugin dir to pass, got %+v", repStagedOK)
	}

	// 4. Redirected AGY_FAMILY_USAGE_DATA: binary in fakeData/plugin-updates MUST NOT enter trusted update branch.
	fakeStagedPath, _ := seedStagedRelease(t, filepath.Join(fakeData, "plugin-updates"), "0.4.21", priv)
	executablePath = func() (string, error) { return fakeStagedPath, nil }
	repFakeData := currentIntegrity(dirs)
	if repFakeData.ManifestOK {
		t.Fatalf("binary in AGY_FAMILY_USAGE_DATA fake plugin-updates must NOT pass integrity, got %+v", repFakeData)
	}
}

func TestIntegritySymlinkedPluginDir(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()

	realDir := seedSignedPluginDir(t, "0.4.20", priv)
	linkDir := filepath.Join(t.TempDir(), "symlink-plugin")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unavailable in test environment: %v", err)
	}

	// Running via symlinked directory resolves cleanly and passes.
	linkExe := filepath.Join(linkDir, exeName)
	rep := assessIntegrityAt(linkExe, linkDir, "", "0.4.20", pubHex)
	if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
		t.Fatalf("expected symlinked valid plugin dir to pass, got %+v", rep)
	}

	// Tampering hooks.json through realDir is detected via symlinked path too.
	if err := os.WriteFile(filepath.Join(realDir, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	tampered := assessIntegrityAt(linkExe, linkDir, "", "0.4.20", pubHex)
	if tampered.ManifestOK || !slices.Contains(tampered.ManifestIssues, "hooks.json") {
		t.Fatalf("expected tampered hooks.json to be caught via symlink, got %+v", tampered)
	}
}
