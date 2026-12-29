package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func TestManifestSubcommandSchemaSelection(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "release.key")
	if err := run([]string{"init", keyPath}); err != nil {
		t.Fatalf("init key: %v", err)
	}

	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agy-usage", "hooks.json", "mcp_config.json", "plugin.json"} {
		if err := os.WriteFile(filepath.Join(stage, name), []byte("fixture-"+name), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Default signs v2.
	outDefault := filepath.Join(tmp, "manifest-default.json")
	if err := run([]string{"manifest", keyPath, "agy", "0.4.23", stage, outDefault, "darwin-arm64"}); err != nil {
		t.Fatalf("default manifest: %v", err)
	}
	var mDefault familyupdate.Manifest
	raw, err := os.ReadFile(outDefault)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mDefault); err != nil {
		t.Fatal(err)
	}
	if mDefault.Schema != familyupdate.ManifestSchemaV2 {
		t.Fatalf("default schema = %q, want %q", mDefault.Schema, familyupdate.ManifestSchemaV2)
	}

	// Explicit --schema v1 signs v1.
	outV1 := filepath.Join(tmp, "manifest-v1.json")
	if err := run([]string{"manifest", "--schema", "v1", keyPath, "agy", "0.4.22", stage, outV1, "darwin-arm64"}); err != nil {
		t.Fatalf("v1 manifest: %v", err)
	}
	var mV1 familyupdate.Manifest
	raw, err = os.ReadFile(outV1)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mV1); err != nil {
		t.Fatal(err)
	}
	if mV1.Schema != familyupdate.ManifestSchemaV1 {
		t.Fatalf("v1 schema = %q, want %q", mV1.Schema, familyupdate.ManifestSchemaV1)
	}

	// Explicit --schema=v2 signs v2.
	outV2 := filepath.Join(tmp, "manifest-v2.json")
	if err := run([]string{"manifest", "--schema=v2", keyPath, "agy", "0.4.23", stage, outV2, "darwin-amd64"}); err != nil {
		t.Fatalf("v2 manifest: %v", err)
	}
	var mV2 familyupdate.Manifest
	raw, err = os.ReadFile(outV2)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mV2); err != nil {
		t.Fatal(err)
	}
	if mV2.Schema != familyupdate.ManifestSchemaV2 {
		t.Fatalf("v2 schema = %q, want %q", mV2.Schema, familyupdate.ManifestSchemaV2)
	}

	// Invalid schema is rejected.
	outBad := filepath.Join(tmp, "manifest-bad.json")
	if err := run([]string{"manifest", "--schema", "v99", keyPath, "agy", "0.4.23", stage, outBad, "darwin-arm64"}); err == nil {
		t.Fatal("expected error for invalid --schema v99, got nil")
	}
	if err := run([]string{"manifest", "--schema"}); err == nil || !strings.Contains(err.Error(), "--schema") {
		t.Fatalf("expected missing --schema value error, got %v", err)
	}
}

func TestManifestDefaultOutputVerifiedByServerV2Contract(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "release.key")
	if err := run([]string{"init", keyPath}); err != nil {
		t.Fatalf("init key: %v", err)
	}
	key, err := loadKey(keyPath)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	pub := key.Public().(ed25519.PublicKey)

	platforms := []string{"windows-amd64", "darwin-arm64", "darwin-amd64"}
	for _, plat := range platforms {
		stage := filepath.Join(tmp, "stage-"+plat)
		if err := os.MkdirAll(stage, 0755); err != nil {
			t.Fatal(err)
		}
		exeName := familyupdate.BinaryNameForPlatform(plat)
		for _, name := range []string{exeName, "hooks.json", "mcp_config.json", "plugin.json"} {
			if err := os.WriteFile(filepath.Join(stage, name), []byte("fixture-"+plat+"-"+name), 0644); err != nil {
				t.Fatal(err)
			}
		}

		outPath := filepath.Join(tmp, "manifest-"+plat+".json")
		if err := run([]string{"manifest", keyPath, "agy", "0.4.23", stage, outPath, plat}); err != nil {
			t.Fatalf("%s default manifest: %v", plat, err)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		var m familyupdate.Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m.Schema != familyupdate.ManifestSchemaV2 {
			t.Fatalf("%s schema = %q, want %q", plat, m.Schema, familyupdate.ManifestSchemaV2)
		}
		sig, err := hex.DecodeString(m.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			t.Fatalf("%s invalid signature hex", plat)
		}
		exeHash := m.Files[exeName].SHA256
		msgV2 := familyupdate.ManifestSignMessageV2("agy", "0.4.23", plat, exeHash, m.ManifestHash)
		if !ed25519.Verify(pub, msgV2, sig) {
			t.Fatalf("%s: server manifest/v2 verification failed on default agy-release manifest output", plat)
		}
		// Swapping platform must fail verification.
		otherPlat := "darwin-amd64"
		if plat == "darwin-amd64" {
			otherPlat = "darwin-arm64"
		}
		wrongMsg := familyupdate.ManifestSignMessageV2("agy", "0.4.23", otherPlat, exeHash, m.ManifestHash)
		if ed25519.Verify(pub, wrongMsg, sig) {
			t.Fatalf("%s: server manifest/v2 unexpectedly accepted swapped platform %s", plat, otherPlat)
		}
	}
}

func TestReleaseGateManifestV2Readiness(t *testing.T) {
	t.Setenv("AGY_SERVER_MANIFEST_V2_READY", "")
	t.Setenv("AGY_MAGPIE_SERVER_REPO", "")

	// 1. Historical version (< 0.4.23) with explicit manifest/v1 passes without server confirmation.
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v1"}); err != nil {
		t.Fatalf("expected v0.4.22 with --manifest-schema v1 to pass release gate without confirmation, got %v", err)
	}
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", familyupdate.ManifestSchemaV1}); err != nil {
		t.Fatalf("expected v0.4.22 with explicit manifest/v1 URI to pass release gate without confirmation, got %v", err)
	}

	// 1b. Historical version (< 0.4.23) with v2 (default or explicit) MUST be blocked when server confirmation is missing.
	if err := run([]string{"gate", "--version", "0.4.22"}); err == nil {
		t.Fatal("expected v0.4.22 with default v2 schema to be blocked when server manifest/v2 readiness is unconfirmed")
	}
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v2"}); err == nil {
		t.Fatal("expected v0.4.22 with --manifest-schema v2 to be blocked when server manifest/v2 readiness is unconfirmed")
	}
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", familyupdate.ManifestSchemaV2}); err == nil {
		t.Fatal("expected v0.4.22 with manifest/v2 URI to be blocked when server manifest/v2 readiness is unconfirmed")
	}

	// 1c. Invalid --manifest-schema is rejected regardless of version.
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v99"}); err == nil {
		t.Fatal("expected invalid --manifest-schema v99 to be blocked for v0.4.22")
	}

	// 2. Version >= 0.4.23 is blocked when server confirmation is missing.
	if err := run([]string{"gate", "--version", "0.4.23"}); err == nil {
		t.Fatal("expected v0.4.23 to be blocked when server manifest/v2 readiness is unconfirmed")
	}

	// 3. Version >= 0.4.23 with --manifest-schema v1 is blocked even when server is ready.
	if err := run([]string{"gate", "--version", "0.4.23", "--manifest-schema", "v1", "--server-manifest-v2-ready"}); err == nil {
		t.Fatal("expected v0.4.23 with --manifest-schema v1 to be blocked")
	}

	// 4. Simulated un-upgraded server repo (only manifest/v1) blocks v2 for both 0.4.22 and >= 0.4.23 even if ready flag is passed.
	oldServer := t.TempDir()
	oldIntegrityDir := filepath.Join(oldServer, "internal", "family")
	if err := os.MkdirAll(oldIntegrityDir, 0755); err != nil {
		t.Fatal(err)
	}
	oldIntegritySrc := `package family
func manifestSignMessage(client, version, binarySHA256, manifestHash string) []byte {
	return fmt.Appendf(nil, "agy-family-usage/manifest/v1\n%s\n%s\n%s\n%s\n", client, version, binarySHA256, manifestHash)
}
`
	if err := os.WriteFile(filepath.Join(oldIntegrityDir, "integrity.go"), []byte(oldIntegritySrc), 0644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v2", "--server-repo", oldServer}); err == nil {
		t.Fatal("expected un-upgraded server repo to block v0.4.22 + v2 release gate")
	}
	if err := run([]string{"gate", "--version", "0.4.23", "--server-repo", oldServer}); err == nil {
		t.Fatal("expected un-upgraded server repo to block v0.4.23 release gate")
	}
	if err := run([]string{"gate", "--version", "0.4.23", "--server-repo", oldServer, "--server-manifest-v2-ready"}); err == nil {
		t.Fatal("expected un-upgraded server repo check not to be bypassed by --server-manifest-v2-ready")
	}

	// 5. Simulated upgraded server repo with manifest/v2 and 0.4.23 cutoff passes v2 for 0.4.22 and >= 0.4.23.
	newServer := t.TempDir()
	newIntegrityDir := filepath.Join(newServer, "internal", "family")
	if err := os.MkdirAll(newIntegrityDir, 0755); err != nil {
		t.Fatal(err)
	}
	newIntegritySrc := `package family
const minManifestV2Version = "0.4.23"
func manifestSignMessageV2(client, version, platform, binarySHA256, manifestHash string) []byte {
	return fmt.Appendf(nil, "agy-family-usage/manifest/v2\n%s\n%s\n%s\n%s\n%s\n", client, version, platform, binarySHA256, manifestHash)
}
`
	if err := os.WriteFile(filepath.Join(newIntegrityDir, "integrity.go"), []byte(newIntegritySrc), 0644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v2", "--server-repo", newServer}); err != nil {
		t.Fatalf("expected upgraded server repo to pass v0.4.22 + v2 release gate, got %v", err)
	}
	if err := run([]string{"gate", "--version", "0.4.23", "--server-repo", newServer}); err != nil {
		t.Fatalf("expected upgraded server repo to pass v0.4.23 release gate, got %v", err)
	}

	// 6. Explicit --server-manifest-v2-ready flag or env passes v2 for 0.4.22 and >= 0.4.23.
	if err := run([]string{"gate", "--version", "0.4.22", "--manifest-schema", "v2", "--server-manifest-v2-ready"}); err != nil {
		t.Fatalf("expected --server-manifest-v2-ready to pass v0.4.22 + v2 release gate, got %v", err)
	}
	if err := run([]string{"gate", "--version", "0.4.23", "--server-manifest-v2-ready"}); err != nil {
		t.Fatalf("expected --server-manifest-v2-ready to pass v0.4.23 release gate, got %v", err)
	}
	t.Setenv("AGY_SERVER_MANIFEST_V2_READY", "1")
	if err := run([]string{"gate", "--version", "0.4.24"}); err != nil {
		t.Fatalf("expected AGY_SERVER_MANIFEST_V2_READY=1 to pass v0.4.24 release gate, got %v", err)
	}
}
