//go:build darwin || linux

package familyupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineRunStripsPresetPluginRootEnvUnix(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", "/fake/dir")

	script := []byte("#!/bin/sh\nif [ \"$1\" = \"--update-version\" ]; then\n  echo 0.3.10\n  exit 0\nfi\nprintf '%s' \"$AGY_USAGE_PLUGIN_ROOT\" > \"$2\"\n")
	dir := t.TempDir()
	engine := Engine{Data: dir, Client: "agy", Version: "0.3.9", Key: hex.EncodeToString(pub)}
	good, err := Describe("agy", "0.3.10", bytes.NewReader(script), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Install(context.Background(), good, script); err != nil {
		t.Fatalf("install failed: %v", err)
	}

	outFile := filepath.Join(dir, "child-env.txt")
	code, running := engine.Run([]string{"--dump-plugin-root", outFile})
	if !running || code != 0 {
		t.Fatalf("Run = (%d, %v), want (0, true)", code, running)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(raw))
	want := pluginRootFromExe()
	if got == "/fake/dir" || got != want {
		t.Fatalf("child AGY_USAGE_PLUGIN_ROOT = %q, want %q (must not preserve /fake/dir)", got, want)
	}
}

func TestEngineLaunchExitErrorReturnsRanTrueUnix(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	script := []byte("#!/bin/sh\nif [ \"$1\" = \"--update-version\" ]; then\n  echo 0.3.10\n  exit 0\nfi\nexit 7\n")
	dir := t.TempDir()
	engine := Engine{Data: dir, Client: "agy", Version: "0.3.9", Key: hex.EncodeToString(pub)}
	good, err := Describe("agy", "0.3.10", bytes.NewReader(script), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Install(context.Background(), good, script); err != nil {
		t.Fatalf("install failed: %v", err)
	}
	res := engine.Launch([]string{"watch"})
	if !res.Ran || res.Err != nil || res.Code != 7 || res.Version != "0.3.10" {
		t.Fatalf("Launch() = %+v, want {Code:7 Ran:true Version:0.3.10 Err:nil}", res)
	}
}
