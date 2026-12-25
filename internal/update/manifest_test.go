package familyupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func seedManifestDir(t *testing.T, platform, ver string, priv ed25519.PrivateKey) (string, Manifest) {
	t.Helper()
	dir := t.TempDir()
	exeName := BinaryNameForPlatform(platform)
	files := map[string]string{
		exeName:           "signed-binary-" + ver,
		"hooks.json":      `{"agy-family-usage":{"SessionStart":[]}}`,
		"mcp_config.json": `{"mcpServers":{}}`,
		"plugin.json":     `{"name":"agy-usage","version":"` + ver + `"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := SignManifestFor(dir, "agy", ver, platform, priv)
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
	return dir, m
}

func withDigestCounter(t *testing.T) *atomic.Int64 {
	t.Helper()
	var calls atomic.Int64
	orig := fileDigest
	fileDigest = func(path string) (string, int64, error) {
		calls.Add(1)
		return orig(path)
	}
	t.Cleanup(func() { fileDigest = orig })
	return &calls
}

func TestVerifyManifestGuardsBeforeDiskHash(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	platform := PlatformID()

	t.Run("oversized_manifest_rejected_before_hashing", func(t *testing.T) {
		calls := withDigestCounter(t)
		dir := t.TempDir()
		oversized := strings.Repeat(" ", maxManifestBytes+1024)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(oversized), 0600); err != nil {
			t.Fatal(err)
		}
		_, issues := VerifyManifestFor(dir, "agy", platform, pubHex)
		if !slices.Equal(issues, []string{"manifest.json"}) {
			t.Fatalf("oversized manifest issues = %v, want [manifest.json]", issues)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 disk hash calls, got %d", calls.Load())
		}
	})

	t.Run("symlink_manifest_rejected_before_hashing", func(t *testing.T) {
		calls := withDigestCounter(t)
		dir, _ := seedManifestDir(t, platform, "0.4.21", priv)
		realPath := filepath.Join(t.TempDir(), "real-manifest.json")
		raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(dir, "manifest.json")
		if err := os.Remove(manifestPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, manifestPath); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		_, issues := VerifyManifestFor(dir, "agy", platform, pubHex)
		if !slices.Equal(issues, []string{"manifest.json"}) {
			t.Fatalf("symlink manifest issues = %v, want [manifest.json]", issues)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 disk hash calls for symlink manifest, got %d", calls.Load())
		}
	})

	t.Run("path_traversal_and_absolute_entries_rejected_before_hashing", func(t *testing.T) {
		badNames := []string{
			"../outside.txt",
			"sub/file.json",
			`sub\file.json`,
			filepath.Join(t.TempDir(), "abs.txt"),
			"..",
			".",
		}
		for _, badName := range badNames {
			calls := withDigestCounter(t)
			dir, m := seedManifestDir(t, platform, "0.4.21", priv)
			m.Files[badName] = ManifestFile{
				SHA256: strings.Repeat("a", 64),
				Size:   12,
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, issues := VerifyManifestFor(dir, "agy", platform, pubHex)
			if !slices.Equal(issues, []string{"manifest.json"}) {
				t.Fatalf("bad entry %q issues = %v, want [manifest.json]", badName, issues)
			}
			if calls.Load() != 0 {
				t.Fatalf("bad entry %q triggered %d disk hash calls, want 0", badName, calls.Load())
			}
		}
	})

	t.Run("unsigned_or_wrong_signature_rejected_before_hashing", func(t *testing.T) {
		calls := withDigestCounter(t)
		dir, _ := seedManifestDir(t, platform, "0.4.21", otherPriv)
		_, issues := VerifyManifestFor(dir, "agy", platform, pubHex)
		if !slices.Equal(issues, []string{"manifest.signature"}) {
			t.Fatalf("wrong signature issues = %v, want [manifest.signature]", issues)
		}
		if calls.Load() != 0 {
			t.Fatalf("wrong signature triggered %d disk hash calls, want 0", calls.Load())
		}
	})

	t.Run("valid_signature_hashes_files_and_catches_disk_tampering", func(t *testing.T) {
		calls := withDigestCounter(t)
		dir, _ := seedManifestDir(t, platform, "0.4.21", priv)
		m, issues := VerifyManifestFor(dir, "agy", platform, pubHex)
		if len(issues) != 0 || m.Version != "0.4.21" {
			t.Fatalf("valid manifest failed: version=%q issues=%v", m.Version, issues)
		}
		if calls.Load() != int64(len(RequiredFilesForPlatform(platform))) {
			t.Fatalf("valid manifest hash calls = %d, want %d", calls.Load(), len(RequiredFilesForPlatform(platform)))
		}
		if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{"tampered":true}`), 0600); err != nil {
			t.Fatal(err)
		}
		_, tamperedIssues := VerifyManifestFor(dir, "agy", platform, pubHex)
		if !slices.Equal(tamperedIssues, []string{"hooks.json"}) {
			t.Fatalf("tampered hooks.json issues = %v, want [hooks.json]", tamperedIssues)
		}
	})
}
