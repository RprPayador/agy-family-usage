package familyupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(main *testing.M) {
	if os.Getenv("FAMILY_TEST_HELPER") == "1" {
		helper()
		os.Exit(0)
	}
	os.Exit(main.Run())
}

func helper() {
	if len(os.Args) == 2 && os.Args[1] == "--update-version" {
		version := os.Getenv("FAMILY_TEST_REPORT_VERSION")
		if version == "" {
			version = "0.3.10"
		}
		fmt.Println(version)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--sleep-ms" {
		time.Sleep(500 * time.Millisecond)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--dump-plugin-root" {
		if err := os.WriteFile(os.Args[2], []byte(os.Getenv("AGY_USAGE_PLUGIN_ROOT")), 0600); err != nil {
			os.Exit(2)
		}
		return
	}
	if len(os.Args) == 2 {
		if err := os.WriteFile(os.Args[1], []byte("ran"), 0600); err != nil {
			os.Exit(2)
		}
	}
}

func helperBinary(t *testing.T) []byte {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEngineInstallAndRunSignedReleases(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAMILY_TEST_HELPER", "1")
	dir := t.TempDir()
	helper := helperBinary(t)
	engine := Engine{Data: dir, Client: "agy", Version: "0.3.9", Key: hex.EncodeToString(pub)}
	folder := filepath.Join(dir, "plugin-updates")
	startFile := filepath.Join(folder, "agy.json")
	ctx := context.Background()

	good, err := Describe("agy", "0.3.10", bytes.NewReader(helper), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "0.3.10")
	if err := engine.Install(ctx, good, helper); err != nil {
		t.Fatalf("valid install: %v", err)
	}
	descriptor, err := os.ReadFile(startFile)
	if err != nil {
		t.Fatal(err)
	}
	var installed Release
	if json.Unmarshal(descriptor, &installed) != nil || installed != good {
		t.Fatalf("installed descriptor = %+v, want %+v", installed, good)
	}
	marker := filepath.Join(dir, "run.txt")
	code, running := engine.Run([]string{marker})
	if !running || code != 0 {
		t.Fatalf("Run after install = (%d, %v), want (0, true)", code, running)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "ran" {
		t.Fatalf("staged binary marker = %q, %v", raw, err)
	}

	badSignature := good
	badSignature.Version = "0.3.11"
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "0.3.11")
	if err := engine.Install(ctx, badSignature, helper); !errors.Is(err, errRelease) {
		t.Fatalf("bad signature install error = %v, want %v", err, errRelease)
	}
	if raw, err := os.ReadFile(startFile); err != nil || !bytes.Equal(raw, descriptor) {
		t.Fatal("bad signature replaced the start descriptor")
	}
	if matches, _ := filepath.Glob(filepath.Join(folder, "agy-0.3.11-*.exe")); len(matches) != 0 {
		t.Fatal("bad signature staged a binary")
	}

	corruptRelease, err := Describe("agy", "0.3.11", bytes.NewReader(helper), key)
	if err != nil {
		t.Fatal(err)
	}
	corruptData := bytes.Clone(helper)
	corruptData[len(corruptData)-1] ^= 1
	if err := engine.Install(ctx, corruptRelease, corruptData); !errors.Is(err, errRelease) {
		t.Fatalf("corrupted payload install error = %v, want %v", err, errRelease)
	}
	if raw, err := os.ReadFile(startFile); err != nil || !bytes.Equal(raw, descriptor) {
		t.Fatal("corrupted payload replaced the start descriptor")
	}
	if matches, _ := filepath.Glob(filepath.Join(folder, "agy-0.3.11-*.exe")); len(matches) != 0 {
		t.Fatal("corrupted payload staged a binary")
	}

	probeRelease, err := Describe("agy", "0.3.12", bytes.NewReader(helper), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "9.9.9")
	if err := engine.Install(ctx, probeRelease, helper); !errors.Is(err, errRelease) {
		t.Fatalf("wrong probe version error = %v, want %v", err, errRelease)
	}
	if raw, err := os.ReadFile(startFile); err != nil || !bytes.Equal(raw, descriptor) {
		t.Fatal("failed probe replaced the start descriptor")
	}
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "0.3.10")
	if code, running := engine.Run([]string{marker}); !running || code != 0 {
		t.Fatalf("Run after rejected installs = (%d, %v), want (0, true)", code, running)
	}

	staged := filepath.Join(folder, good.binary())
	raw, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(staged, raw, 0600); err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(dir, "fallback.txt")
	if code, running := engine.Run([]string{marker}); running || code != 0 {
		t.Fatalf("Run with corrupted staged binary = (%d, %v), want (0, false)", code, running)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("corrupted staged binary ran")
	}
	if err := os.WriteFile(staged, helper, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(startFile, []byte(strings.Replace(string(descriptor), good.Signature, strings.Repeat("0", 128), 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if code, running := engine.Run([]string{marker}); running || code != 0 {
		t.Fatalf("Run with tampered descriptor = (%d, %v), want (0, false)", code, running)
	}
}

func TestEngineRunStripsPresetPluginRootEnvWindows(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAMILY_TEST_HELPER", "1")
	t.Setenv("FAMILY_TEST_REPORT_VERSION", "0.3.10")
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", `C:\fake\dir`)

	dir := t.TempDir()
	helper := helperBinary(t)
	engine := Engine{Data: dir, Client: "agy", Version: "0.3.9", Key: hex.EncodeToString(pub)}
	good, err := Describe("agy", "0.3.10", bytes.NewReader(helper), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Install(context.Background(), good, helper); err != nil {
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
	if strings.EqualFold(got, `C:\fake\dir`) || !strings.EqualFold(got, want) {
		t.Fatalf("child AGY_USAGE_PLUGIN_ROOT = %q, want %q (must not preserve fake dir)", got, want)
	}
}
