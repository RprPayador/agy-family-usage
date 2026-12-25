//go:build windows

package familyupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func buildSignedZipFixture(t *testing.T, ver string, exeData []byte, priv ed25519.PrivateKey, mutate func(map[string][]byte)) (Release, []byte) {
	t.Helper()
	stage := t.TempDir()
	platform := PlatformID()
	exeName := BinaryNameForPlatform(platform)
	files := map[string][]byte{
		exeName:           exeData,
		"hooks.json":      []byte(`{"agy-family-usage":{"SessionStart":[]}}`),
		"mcp_config.json": []byte(`{"mcpServers":{}}`),
		"plugin.json":     []byte(`{"name":"agy-usage","version":"` + ver + `"}`),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(stage, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := SignManifestFor(stage, "agy", ver, platform, priv)
	if err != nil {
		t.Fatal(err)
	}
	mRaw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = mRaw
	if mutate != nil {
		mutate(files)
	}
	rel, err := DescribeFor(platform, "agy", ver, bytes.NewReader(exeData), priv)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return rel, buf.Bytes()
}

func TestInstallWritesPerVersionDescriptorAndInstallBundleSwapsLiveExe(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	t.Setenv("FAMILY_TEST_HELPER", "1")
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "0.4.18")
	helper := helperBinary(t)

	// Seed a pluginRoot running version 0.4.15.
	pluginRoot := t.TempDir()
	platform := PlatformID()
	exeName := BinaryNameForPlatform(platform)
	if err := os.WriteFile(filepath.Join(pluginRoot, exeName), helper, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginRoot, "plugin.json"), []byte(`{"name":"agy-usage","version":"0.4.15"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginRoot, "hooks.json"), []byte(`{"old":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginRoot, "mcp_config.json"), []byte(`{"old":true}`), 0644); err != nil {
		t.Fatal(err)
	}

	// Hold pluginRoot/<exeName> open/executing while InstallBundle performs rename-aside on Windows!
	// Launch a long-enough-lived ping/sleep? Our helper returns quickly unless we run it or just verify
	// live process rename on Windows using a tiny cmd/exe lock or helper check.
	// Using a running process copied to targetExe verifies NTFS rename semantics directly.
	dataDir := t.TempDir()
	engine := Engine{Data: dataDir, Client: "agy", Version: "0.4.15", Key: pubHex}
	rel, zipBytes := buildSignedZipFixture(t, "0.4.18", helper, priv, nil)

	// Keep a handle to targetExe open with read+execute share semantics (matching a running Windows process).
	liveExePath := filepath.Join(pluginRoot, exeName)
	openProc := exec.Command(liveExePath, "--sleep-ms")
	if err := openProc.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	if err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes); err != nil {
		_ = openProc.Process.Kill()
		_ = openProc.Wait()
		t.Fatalf("InstallBundle failed with live running exe: %v", err)
	}
	if err := openProc.Wait(); err != nil {
		t.Fatalf("live running old exe failed after rename: %v", err)
	}

	// 1. pluginRoot/plugin.json and manifest.json must now be valid 0.4.18!
	manifest, issues := VerifyManifestFor(pluginRoot, "agy", platform, pubHex)
	if len(issues) > 0 || manifest.Version != "0.4.18" {
		t.Fatalf("pluginRoot manifest after InstallBundle = (%s, %v), want (0.4.18, nil)", manifest.Version, issues)
	}
	var pj struct {
		Version string `json:"version"`
	}
	rawPJ, err := os.ReadFile(filepath.Join(pluginRoot, "plugin.json"))
	if err != nil || json.Unmarshal(rawPJ, &pj) != nil || pj.Version != "0.4.18" {
		t.Fatalf("plugin.json after InstallBundle = %q, err=%v", rawPJ, err)
	}

	// 2. plugin-updates/ must contain BOTH per-version descriptor AND agy.json!
	perVerDescPath := filepath.Join(engine.folder(), rel.descriptor())
	rawDesc, err := os.ReadFile(perVerDescPath)
	if err != nil {
		t.Fatalf("missing per-version descriptor %s: %v", perVerDescPath, err)
	}
	var stored Release
	if err := json.Unmarshal(rawDesc, &stored); err != nil || stored != rel {
		t.Fatalf("per-version descriptor = %+v, want %+v", stored, rel)
	}
	rawStart, err := os.ReadFile(filepath.Join(engine.folder(), engine.startFile()))
	if err != nil || !bytes.Equal(rawStart, rawDesc) {
		t.Fatalf("agy.json mismatch with per-version descriptor")
	}

	// 3. Reject tampered plugin.json in zip.
	_, badZip := buildSignedZipFixture(t, "0.4.19", helper, priv, func(f map[string][]byte) {
		f["plugin.json"] = []byte(`{"name":"agy-usage","version":"0.4.19","tampered":true}`)
	})
	rel19, _ := DescribeFor(platform, "agy", "0.4.19", bytes.NewReader(helper), priv)
	if err := engine.InstallBundle(context.Background(), pluginRoot, rel19, badZip); !errors.Is(err, errBundleRejected) {
		t.Fatalf("tampered zip err = %v, want errBundleRejected", err)
	}

	// 4. Reject zip traversal entry.
	_, traversalZip := buildSignedZipFixture(t, "0.4.19", helper, priv, func(f map[string][]byte) {
		f["../evil.txt"] = []byte("boom")
	})
	if err := engine.InstallBundle(context.Background(), pluginRoot, rel19, traversalZip); !errors.Is(err, errBundleRejected) {
		t.Fatalf("traversal zip err = %v, want errBundleRejected", err)
	}
}
