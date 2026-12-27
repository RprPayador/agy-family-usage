package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func TestIntegrityV0423HeadersMatchServerManifestV2Contract(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()
	platform := familyupdate.PlatformID()

	isolatedHome := t.TempDir()
	t.Setenv("HOME", isolatedHome)
	t.Setenv("USERPROFILE", isolatedHome)

	dir := seedSignedPluginDir(t, "0.4.23", priv)
	exe := filepath.Join(dir, exeName)

	rep := assessIntegrityAt(exe, dir, "", "0.4.23", pubHex)
	if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
		t.Fatalf("expected valid v0.4.23 integrity, got %+v", rep)
	}

	hdrs := rep.headers()
	// Zero-protocol-change contract: only the existing 5 X-Magpie-Client-* headers are emitted.
	if len(hdrs) != 5 {
		t.Fatalf("expected exactly 5 integrity headers, got %d: %+v", len(hdrs), hdrs)
	}
	if hdrs[hdrClientVersion] != "0.4.23" || hdrs[hdrClientPlatform] != platform {
		t.Fatalf("unexpected version/platform headers: %+v", hdrs)
	}

	sig, err := hex.DecodeString(hdrs[hdrClientManifestSig])
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("invalid manifest sig header: %q", hdrs[hdrClientManifestSig])
	}

	// Server verifies X-Magpie-Client-Manifest-Sig using 6-field manifest/v2 message.
	msgV2 := familyupdate.ManifestSignMessageV2(clientKind, "0.4.23", platform, hdrs[hdrClientHash], hdrs[hdrClientManifestHash])
	if !ed25519.Verify(pub, msgV2, sig) {
		t.Fatal("X-Magpie-Client-Manifest-Sig failed 6-field manifest/v2 server verification")
	}

	// Legacy 5-field manifest/v1 message must NOT match a v0.4.23 v2 signature.
	msgV1 := familyupdate.ManifestSignMessageV1(clientKind, "0.4.23", hdrs[hdrClientHash], hdrs[hdrClientManifestHash])
	if ed25519.Verify(pub, msgV1, sig) {
		t.Fatal("v0.4.23 signature unexpectedly verified against legacy 5-field manifest/v1")
	}
}
