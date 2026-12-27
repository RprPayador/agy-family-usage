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
	"testing"
)

func TestMultiPlatformReleaseDescriptors(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	for _, tc := range []struct {
		platform string
		omitPlat bool
		binName  string
		ext      string
	}{
		{"windows-amd64", true, "agy-usage.exe", ".exe"},
		{"darwin-arm64", false, "agy-usage", ""},
		{"darwin-amd64", false, "agy-usage", ""},
	} {
		if got := BinaryNameForPlatform(tc.platform); got != tc.binName {
			t.Fatalf("%s binary name = %q, want %q", tc.platform, got, tc.binName)
		}
		if got := ReleaseExtForPlatform(tc.platform); got != tc.ext {
			t.Fatalf("%s ext = %q, want %q", tc.platform, got, tc.ext)
		}
		payload := "binary-payload-" + tc.platform
		rel, err := DescribeFor(tc.platform, "agy", "0.4.16", strings.NewReader(payload), priv)
		if err != nil {
			t.Fatalf("%s DescribeFor: %v", tc.platform, err)
		}
		if tc.omitPlat && rel.Platform != "" {
			t.Fatalf("windows-amd64 descriptor must omit platform, got %q", rel.Platform)
		}
		if !tc.omitPlat && rel.Platform != tc.platform {
			t.Fatalf("%s descriptor platform = %q", tc.platform, rel.Platform)
		}
		raw, err := json.Marshal(rel)
		if err != nil {
			t.Fatal(err)
		}
		if tc.omitPlat && strings.Contains(string(raw), `"platform"`) {
			t.Fatalf("windows-amd64 JSON unexpectedly contains platform field: %s", raw)
		}
		if !rel.TrustedFor(tc.platform, "agy", "0.4.15", pubHex) {
			t.Fatalf("%s valid descriptor rejected", tc.platform)
		}
		if !rel.matches(strings.NewReader(payload)) {
			t.Fatalf("%s digest check failed", tc.platform)
		}
		// Reject cross-platform replay.
		for _, other := range []string{"windows-amd64", "darwin-arm64", "darwin-amd64"} {
			if other != tc.platform && rel.TrustedFor(other, "agy", "0.4.15", pubHex) {
				t.Fatalf("%s descriptor erroneously trusted on %s", tc.platform, other)
			}
		}
		if !strings.HasSuffix(rel.binary(), tc.ext) {
			t.Fatalf("%s staged binary %q missing ext %q", tc.platform, rel.binary(), tc.ext)
		}
	}
}

func TestMultiPlatformManifestSigningAndVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	for _, platform := range []string{"windows-amd64", "darwin-arm64", "darwin-amd64"} {
		dir := t.TempDir()
		binName := BinaryNameForPlatform(platform)
		for _, name := range RequiredFilesForPlatform(platform) {
			content := "fixture-" + platform + "-" + name
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		m, err := SignManifestFor(dir, "agy", "0.4.16", platform, priv)
		if err != nil {
			t.Fatalf("%s SignManifestFor: %v", platform, err)
		}
		if m.Platform != platform {
			t.Fatalf("manifest platform = %q, want %q", m.Platform, platform)
		}
		if _, ok := m.Files[binName]; !ok {
			t.Fatalf("%s manifest missing binary %q", platform, binName)
		}
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, issues := VerifyManifestFor(dir, "agy", platform, pubHex); len(issues) != 0 {
			t.Fatalf("%s VerifyManifestFor failed: %v", platform, issues)
		}
		// Reject manifest verified against wrong platform.
		other := "darwin-amd64"
		if platform == other {
			other = "darwin-arm64"
		}
		if _, issues := VerifyManifestFor(dir, "agy", other, pubHex); len(issues) == 0 {
			t.Fatalf("%s manifest erroneously verified on %s", platform, other)
		}
		// Tampering plaintext platform between darwin-arm64 and darwin-amd64 must fail Ed25519 signature verification.
		if platform == "darwin-arm64" || platform == "darwin-amd64" {
			tampered := m
			tampered.Platform = other
			tamperedRaw, err := json.MarshalIndent(tampered, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), tamperedRaw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, issues := VerifyManifestFor(dir, "agy", other, pubHex); !slices.Equal(issues, []string{"manifest.signature"}) {
				t.Fatalf("%s->%s tampered platform issues = %v, want [manifest.signature]", platform, other, issues)
			}
			// Restore valid manifest before subsequent disk tamper check.
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		// Catch tampered hooks.json.
		if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, issues := VerifyManifestFor(dir, "agy", platform, pubHex); !slices.Contains(issues, "hooks.json") {
			t.Fatalf("%s expected hooks.json tamper detection, got %v", platform, issues)
		}
	}
}
