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

func seedManifestDirWithSchema(t *testing.T, platform, ver, schema string, priv ed25519.PrivateKey) (string, Manifest) {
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
	m, err := SignManifestForWithSchema(dir, "agy", ver, platform, schema, priv)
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

func TestManifestV2PlatformBindingAndV1Transition(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	t.Run("default_sign_uses_v2_and_rejects_darwin_platform_tampering_before_disk_hash", func(t *testing.T) {
		dir, m := seedManifestDir(t, "darwin-arm64", "0.4.23", priv)
		if m.Schema != ManifestSchemaV2 {
			t.Fatalf("default SignManifestFor schema = %q, want %q", m.Schema, ManifestSchemaV2)
		}
		if _, issues := VerifyManifestFor(dir, "agy", "darwin-arm64", pubHex); len(issues) != 0 {
			t.Fatalf("valid darwin-arm64 v2 manifest rejected: %v", issues)
		}

		// Tamper plaintext platform from darwin-arm64 to darwin-amd64 while keeping
		// files, manifestHash, and Ed25519 signature untouched.
		m.Platform = "darwin-amd64"
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}

		calls := withDigestCounter(t)
		_, issues := VerifyManifestFor(dir, "agy", "darwin-amd64", pubHex)
		if !slices.Equal(issues, []string{"manifest.signature"}) {
			t.Fatalf("tampered platform issues = %v, want [manifest.signature]", issues)
		}
		if calls.Load() != 0 {
			t.Fatalf("tampered platform triggered %d disk hash calls, want 0", calls.Load())
		}
	})

	t.Run("v1_accepted_below_cutoff_and_rejected_at_or_above_cutoff", func(t *testing.T) {
		origCutoff := ManifestV2MinVersion
		ManifestV2MinVersion = "0.4.23"
		t.Cleanup(func() { ManifestV2MinVersion = origCutoff })

		// Historical v1 release (< 0.4.23) succeeds.
		dirOld, mOld := seedManifestDirWithSchema(t, "darwin-arm64", "0.4.21", ManifestSchemaV1, priv)
		if mOld.Schema != ManifestSchemaV1 {
			t.Fatalf("v1 manifest schema = %q, want %q", mOld.Schema, ManifestSchemaV1)
		}
		if _, issues := VerifyManifestFor(dirOld, "agy", "darwin-arm64", pubHex); len(issues) != 0 {
			t.Fatalf("historical v1 manifest (0.4.21) rejected: %v", issues)
		}

		// Transition v1 release (0.4.22 < 0.4.23) succeeds.
		dirMid, _ := seedManifestDirWithSchema(t, "windows-amd64", "0.4.22", ManifestSchemaV1, priv)
		if _, issues := VerifyManifestFor(dirMid, "agy", "windows-amd64", pubHex); len(issues) != 0 {
			t.Fatalf("transition v1 manifest (0.4.22) rejected: %v", issues)
		}

		// At cutoff (0.4.23) and above (0.4.24, 9.9.9), v1 must be rejected before disk hashing.
		for _, ver := range []string{"0.4.23", "0.4.24", "9.9.9"} {
			calls := withDigestCounter(t)
			dirNew, _ := seedManifestDirWithSchema(t, "darwin-amd64", ver, ManifestSchemaV1, priv)
			_, issues := VerifyManifestFor(dirNew, "agy", "darwin-amd64", pubHex)
			if !slices.Equal(issues, []string{"manifest.json"}) {
				t.Fatalf("high-version v1 manifest (%s) issues = %v, want [manifest.json]", ver, issues)
			}
			if calls.Load() != 0 {
				t.Fatalf("high-version v1 manifest (%s) triggered %d disk hash calls, want 0", ver, calls.Load())
			}
		}
	})

	t.Run("v1_allowed_when_cutoff_empty_during_open_transition", func(t *testing.T) {
		origCutoff := ManifestV2MinVersion
		ManifestV2MinVersion = ""
		t.Cleanup(func() { ManifestV2MinVersion = origCutoff })

		dir, _ := seedManifestDirWithSchema(t, "darwin-arm64", "0.4.23", ManifestSchemaV1, priv)
		if _, issues := VerifyManifestFor(dir, "agy", "darwin-arm64", pubHex); len(issues) != 0 {
			t.Fatalf("v1 manifest with empty cutoff rejected: %v", issues)
		}
	})

	t.Run("schema_downgrade_from_v2_to_v1_rejected", func(t *testing.T) {
		origCutoff := ManifestV2MinVersion
		ManifestV2MinVersion = ""
		t.Cleanup(func() { ManifestV2MinVersion = origCutoff })

		dir, m := seedManifestDirWithSchema(t, "darwin-arm64", "0.4.21", ManifestSchemaV2, priv)
		m.Schema = ManifestSchemaV1
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, issues := VerifyManifestFor(dir, "agy", "darwin-arm64", pubHex)
		if !slices.Equal(issues, []string{"manifest.signature"}) {
			t.Fatalf("v2->v1 schema downgrade issues = %v, want [manifest.signature]", issues)
		}
	})
}
