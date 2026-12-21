package familyupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func TestReleaseSignatureBindsClientVersionAndBytes(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const payload = "known plugin executable fixture"
	release, err := Describe("agy", "0.3.10", strings.NewReader(payload), key)
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(pub)
	if !release.Trusted("agy", "0.3.9", public) || !release.matches(strings.NewReader(payload)) {
		t.Fatal("valid release was rejected")
	}
	for _, version := range []string{"0.3.10", "0.4.0", "invalid"} {
		if release.Trusted("agy", version, public) {
			t.Fatalf("unexpected candidate for %q", version)
		}
	}
	newVersion := release
	newVersion.Version = "0.3.11"
	if newVersion.Trusted("agy", "0.3.9", public) || release.Trusted("magpie", "0.3.9", public) ||
		release.Trusted("agy", "0.3.9", strings.Repeat("0", 64)) ||
		release.matches(strings.NewReader(payload+"!")) {
		t.Fatal("accepted a release with changed metadata, key or executable")
	}
}
