package familyupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// verifyServerManifestContract mirrors magpie-plus/internal/family/integrity.go
// verifyManifestOrReleaseSignature for 64-hex manifest hashes:
//  1. Verify 6-field manifest/v2 bound to platform first.
//  2. Only fall back to 5-field manifest/v1 when version is valid and strictly < 0.4.23.
func verifyServerManifestContract(pub ed25519.PublicKey, client, version, platform, binarySHA256, manifestHash, sigHex string) bool {
	if len(pub) != ed25519.PublicKeySize || len(manifestHash) != 64 {
		return false
	}
	if _, err := hex.DecodeString(manifestHash); err != nil {
		return false
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	if platform == "" {
		platform = DefaultPlatform
	}
	msgV2 := fmt.Appendf(nil, "agy-family-usage/manifest/v2\n%s\n%s\n%s\n%s\n%s\n",
		client, version, platform, strings.ToLower(binarySHA256), strings.ToLower(manifestHash))
	if ed25519.Verify(pub, msgV2, sig) {
		return true
	}
	if _, valid := versionParts(version); !valid || !Newer(DefaultManifestV2MinVersion, version) {
		return false
	}
	msgV1 := fmt.Appendf(nil, "agy-family-usage/manifest/v1\n%s\n%s\n%s\n%s\n",
		client, version, strings.ToLower(binarySHA256), strings.ToLower(manifestHash))
	return ed25519.Verify(pub, msgV1, sig)
}

func TestManifestCrossRepoSigningContract(t *testing.T) {
	if ManifestSchema != ManifestSchemaV2 {
		t.Fatalf("ManifestSchema = %q, want %q", ManifestSchema, ManifestSchemaV2)
	}
	if DefaultManifestV2MinVersion != "0.4.23" {
		t.Fatalf("DefaultManifestV2MinVersion = %q, want 0.4.23", DefaultManifestV2MinVersion)
	}

	t.Run("canonical_v1_and_v2_payload_bytes", func(t *testing.T) {
		binHash := strings.Repeat("AB", 32)
		mh := strings.Repeat("CD", 32)

		gotV1 := ManifestSignMessageV1("agy", "0.4.22", binHash, mh)
		wantV1 := fmt.Appendf(nil, "agy-family-usage/manifest/v1\nagy\n0.4.22\n%s\n%s\n",
			strings.ToLower(binHash), strings.ToLower(mh))
		if !bytes.Equal(gotV1, wantV1) {
			t.Fatalf("ManifestSignMessageV1 drift:\ngot:  %q\nwant: %q", string(gotV1), string(wantV1))
		}

		gotV2 := ManifestSignMessageV2("agy", "0.4.23", "darwin-arm64", binHash, mh)
		wantV2 := fmt.Appendf(nil, "agy-family-usage/manifest/v2\nagy\n0.4.23\ndarwin-arm64\n%s\n%s\n",
			strings.ToLower(binHash), strings.ToLower(mh))
		if !bytes.Equal(gotV2, wantV2) {
			t.Fatalf("ManifestSignMessageV2 drift:\ngot:  %q\nwant: %q", string(gotV2), string(wantV2))
		}
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	t.Run("v0.4.23_default_v2_passes_server_contract_and_binds_platform", func(t *testing.T) {
		platforms := []string{"windows-amd64", "darwin-arm64", "darwin-amd64"}
		for _, plat := range platforms {
			dir, m := seedManifestDir(t, plat, "0.4.23", priv)
			if m.Schema != ManifestSchemaV2 {
				t.Fatalf("%s: default schema = %q, want %q", plat, m.Schema, ManifestSchemaV2)
			}
			exeHash := m.Files[BinaryNameForPlatform(plat)].SHA256
			if !verifyServerManifestContract(pub, m.Client, m.Version, plat, exeHash, m.ManifestHash, m.Signature) {
				t.Fatalf("%s: server contract rejected valid default v2 manifest", plat)
			}
			if _, issues := VerifyManifestFor(dir, "agy", plat, pubHex); len(issues) != 0 {
				t.Fatalf("%s: client VerifyManifestFor rejected valid v2 manifest: %v", plat, issues)
			}
			// Cross-platform replay must be rejected by server contract.
			for _, otherPlat := range platforms {
				if otherPlat == plat {
					continue
				}
				if verifyServerManifestContract(pub, m.Client, m.Version, otherPlat, exeHash, m.ManifestHash, m.Signature) {
					t.Fatalf("%s -> %s: server contract unexpectedly accepted cross-platform v2 signature", plat, otherPlat)
				}
			}
		}
	})

	t.Run("cutoff_boundary_0.4.22_allows_v1_and_0.4.23_rejects_v1", func(t *testing.T) {
		origCutoff := ManifestV2MinVersion
		ManifestV2MinVersion = DefaultManifestV2MinVersion
		t.Cleanup(func() { ManifestV2MinVersion = origCutoff })

		// 0.4.22 with v1 succeeds on both client and server fallback.
		dirOld, mOld := seedManifestDirWithSchema(t, "darwin-arm64", "0.4.22", ManifestSchemaV1, priv)
		exeOld := mOld.Files[BinaryNameForPlatform("darwin-arm64")].SHA256
		if !verifyServerManifestContract(pub, mOld.Client, mOld.Version, "darwin-arm64", exeOld, mOld.ManifestHash, mOld.Signature) {
			t.Fatal("server contract rejected historical v0.4.22 manifest/v1")
		}
		if _, issues := VerifyManifestFor(dirOld, "agy", "darwin-arm64", pubHex); len(issues) != 0 {
			t.Fatalf("client VerifyManifestFor rejected historical v0.4.22 manifest/v1: %v", issues)
		}

		// 0.4.23 and 0.4.24 with v1 are rejected by both server and client.
		for _, ver := range []string{"0.4.23", "0.4.24"} {
			dirNew, mNew := seedManifestDirWithSchema(t, "darwin-arm64", ver, ManifestSchemaV1, priv)
			exeNew := mNew.Files[BinaryNameForPlatform("darwin-arm64")].SHA256
			if verifyServerManifestContract(pub, mNew.Client, mNew.Version, "darwin-arm64", exeNew, mNew.ManifestHash, mNew.Signature) {
				t.Fatalf("server contract unexpectedly accepted downgraded v%s manifest/v1", ver)
			}
			_, issues := VerifyManifestFor(dirNew, "agy", "darwin-arm64", pubHex)
			if !slices.Equal(issues, []string{"manifest.json"}) {
				t.Fatalf("client VerifyManifestFor for downgraded v%s issues = %v, want [manifest.json]", ver, issues)
			}
			// Ensure manifest.json on disk still parses cleanly as v1 fixture.
			var parsed Manifest
			raw, err := os.ReadFile(filepath.Join(dirNew, "manifest.json"))
			if err != nil || json.Unmarshal(raw, &parsed) != nil || parsed.Schema != ManifestSchemaV1 {
				t.Fatalf("fixture sanity check failed for v%s", ver)
			}
		}
	})
}
