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

func seedSignedPluginDir(t *testing.T, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"agy-usage.exe":   "official-signed-binary-" + ver,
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

func TestIntegrityValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	dir := seedSignedPluginDir(t, "0.4.6", priv)
	exe := filepath.Join(dir, "agy-usage.exe")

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
	otherExe := filepath.Join(t.TempDir(), "custom-agy-usage.exe")
	if err := os.WriteFile(otherExe, []byte("custom-modified-binary"), 0600); err != nil {
		t.Fatal(err)
	}
	mismatch := assessIntegrityAt(otherExe, dir2, "", "0.4.6", pubHex)
	if mismatch.ManifestOK || !slices.Contains(mismatch.ManifestIssues, "agy-usage.exe") {
		t.Fatalf("expected binary mismatch detection, got %+v", mismatch)
	}

	// 4. Staged auto-update binary (0.4.7) running from plugin-updates/ verifies via signed Release + plugin-root manifest.
	dataDir := t.TempDir()
	updDir := filepath.Join(dataDir, "plugin-updates")
	if err := os.MkdirAll(updDir, 0700); err != nil {
		t.Fatal(err)
	}
	stagedPayload := []byte("official-signed-binary-0.4.7")
	stagedPath := filepath.Join(updDir, "agy-0.4.7.exe")
	if err := os.WriteFile(stagedPath, stagedPayload, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := familyupdate.Describe(clientKind, "0.4.7", f, priv)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	relRaw, _ := json.Marshal(rel)
	if err := os.WriteFile(filepath.Join(updDir, "agy.json"), relRaw, 0600); err != nil {
		t.Fatal(err)
	}
	staged := assessIntegrityAt(stagedPath, dir2, dataDir, "0.4.7", pubHex)
	if !staged.ManifestOK || staged.ManifestSig != rel.Signature || staged.BinaryHash != rel.SHA256 {
		t.Fatalf("expected staged update verification to pass, got %+v", staged)
	}

	// 5. Legacy 0.4.5 -> 0.4.6 auto-update (no AGY_USAGE_PLUGIN_ROOT, no manifest.json in plugin-updates/)
	// verifies cleanly via the Ed25519-signed Release descriptor.
	legacyUpgraded := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if !legacyUpgraded.ManifestOK || legacyUpgraded.ManifestSig != rel.Signature || legacyUpgraded.BinaryHash != rel.SHA256 {
		t.Fatalf("expected legacy auto-upgrade verification to pass, got %+v", legacyUpgraded)
	}

	// 6. Per-version descriptor keeps running older staged binary verified even after agy.json advances to newer version.
	oldBinPath := filepath.Join(updDir, "agy-0.4.16-placeholder.exe")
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
	perVerBin := filepath.Join(updDir, clientKind+"-0.4.16-"+relOld.SHA256[:16]+".exe")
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

func TestPluginRootDirFallbackFromPluginUpdates(t *testing.T) {
	home := t.TempDir()
	defaultRoot := filepath.Join(home, ".gemini", "config", "plugins", "agy-usage")
	updatesDir := filepath.Join(t.TempDir(), "agy-family-usage", "plugin-updates")
	stagedExe := filepath.Join(updatesDir, "agy-0.4.19.exe")

	// 1. Explicit AGY_USAGE_PLUGIN_ROOT always wins.
	customEnv := filepath.Join(t.TempDir(), "custom-root")
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", customEnv)
	if got := pluginRootDirWithHome(stagedExe, home); got != customEnv {
		t.Fatalf("env override mismatch: got %q want %q", got, customEnv)
	}

	// 2. Empty env + running from plugin-updates/ + no default plugin.json -> stays updatesDir.
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", "")
	if got := pluginRootDirWithHome(stagedExe, home); !pathEqual(got, updatesDir) {
		t.Fatalf("without default plugin.json expected %q, got %q", updatesDir, got)
	}

	// 3. Empty env + running from plugin-updates/ + default plugin.json exists -> falls back to ~/.gemini/config/plugins/agy-usage.
	if err := os.MkdirAll(defaultRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultRoot, "plugin.json"), []byte(`{"name":"agy-usage","version":"0.4.19"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := pluginRootDirWithHome(stagedExe, home); !pathEqual(got, defaultRoot) {
		t.Fatalf("expected fallback to %q, got %q", defaultRoot, got)
	}

	// 4. Empty env + running from a non-plugin-updates directory -> returns exe directory.
	customInstall := filepath.Join(t.TempDir(), "my-agy-usage")
	if got := pluginRootDirWithHome(filepath.Join(customInstall, "agy-usage.exe"), home); !pathEqual(got, customInstall) {
		t.Fatalf("non-updates exe expected %q, got %q", customInstall, got)
	}
}
