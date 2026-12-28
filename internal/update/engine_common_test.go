package familyupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEngineActiveVersion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("signed-release-payload-v0.4.22")
	rel, err := Describe("agy", "0.4.22", bytes.NewReader(payload), priv)
	if err != nil {
		t.Fatalf("Describe failed: %v", err)
	}
	descriptor, err := json.Marshal(rel)
	if err != nil {
		t.Fatal(err)
	}

	stage := func(t *testing.T) (string, Engine) {
		t.Helper()
		dir := t.TempDir()
		engine := Engine{
			Data:    dir,
			Client:  "agy",
			Version: "0.4.21",
			Key:     hex.EncodeToString(pub),
		}
		folder := engine.folder()
		if err := os.MkdirAll(folder, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, rel.binary()), payload, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, engine.startFile()), descriptor, 0600); err != nil {
			t.Fatal(err)
		}
		return dir, engine
	}

	t.Run("missing_pointer_returns_empty", func(t *testing.T) {
		engine := Engine{
			Data:    t.TempDir(),
			Client:  "agy",
			Version: "0.4.21",
			Key:     hex.EncodeToString(pub),
		}
		if got := engine.ActiveVersion(); got != "" {
			t.Fatalf("ActiveVersion() = %q, want empty", got)
		}
	})

	t.Run("valid_staged_release_returns_version", func(t *testing.T) {
		_, engine := stage(t)
		if got := engine.ActiveVersion(); got != "0.4.22" {
			t.Fatalf("ActiveVersion() = %q, want %q", got, "0.4.22")
		}
	})

	t.Run("empty_key_or_wrong_key_returns_empty", func(t *testing.T) {
		_, engine := stage(t)
		noKey := engine
		noKey.Key = ""
		if got := noKey.ActiveVersion(); got != "" {
			t.Fatalf("empty key ActiveVersion() = %q, want empty", got)
		}
		wrongKey := engine
		wrongKey.Key = hex.EncodeToString(otherPub)
		if got := wrongKey.ActiveVersion(); got != "" {
			t.Fatalf("wrong key ActiveVersion() = %q, want empty", got)
		}
	})

	t.Run("same_or_older_version_returns_empty", func(t *testing.T) {
		_, engine := stage(t)
		same := engine
		same.Version = "0.4.22"
		if got := same.ActiveVersion(); got != "" {
			t.Fatalf("same version ActiveVersion() = %q, want empty", got)
		}
		newerRunning := engine
		newerRunning.Version = "0.4.23"
		if got := newerRunning.ActiveVersion(); got != "" {
			t.Fatalf("older staged ActiveVersion() = %q, want empty", got)
		}
	})

	t.Run("tampered_signature_returns_empty", func(t *testing.T) {
		_, engine := stage(t)
		bad := rel
		sigBytes, _ := hex.DecodeString(bad.Signature)
		sigBytes[0] ^= 0xff
		bad.Signature = hex.EncodeToString(sigBytes)
		badRaw, _ := json.Marshal(bad)
		if err := os.WriteFile(filepath.Join(engine.folder(), engine.startFile()), badRaw, 0600); err != nil {
			t.Fatal(err)
		}
		if got := engine.ActiveVersion(); got != "" {
			t.Fatalf("tampered signature ActiveVersion() = %q, want empty", got)
		}
	})

	t.Run("tampered_or_missing_binary_returns_empty", func(t *testing.T) {
		_, engine := stage(t)
		binPath := filepath.Join(engine.folder(), rel.binary())
		tampered := append([]byte(nil), payload...)
		tampered[0] ^= 0xff
		if err := os.WriteFile(binPath, tampered, 0755); err != nil {
			t.Fatal(err)
		}
		if got := engine.ActiveVersion(); got != "" {
			t.Fatalf("tampered binary ActiveVersion() = %q, want empty", got)
		}
		if err := os.Remove(binPath); err != nil {
			t.Fatal(err)
		}
		if got := engine.ActiveVersion(); got != "" {
			t.Fatalf("missing binary ActiveVersion() = %q, want empty", got)
		}
	})
}

func TestEngineLaunchDistinguishesExecFailure(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no_staged_release_returns_zero_result", func(t *testing.T) {
		engine := Engine{
			Data:    t.TempDir(),
			Client:  "agy",
			Version: "0.4.21",
			Key:     hex.EncodeToString(pub),
		}
		res := engine.Launch([]string{"watch"})
		if res.Ran || res.Err != nil || res.Version != "" || res.Code != 0 {
			t.Fatalf("Launch() = %+v, want zero LaunchResult", res)
		}
	})

	t.Run("verified_unexecutable_binary_returns_explicit_launch_error", func(t *testing.T) {
		// Valid signed & SHA256-verified payload that cannot be executed by the OS
		// (ENOEXEC on Unix, ERROR_BAD_EXE_FORMAT on Windows) simulates noexec or
		// AV/AppLocker blocking exec after a release was staged.
		payload := []byte("not-a-real-executable-binary-image")
		rel, err := Describe("agy", "0.4.22", bytes.NewReader(payload), priv)
		if err != nil {
			t.Fatalf("Describe failed: %v", err)
		}
		descriptor, err := json.Marshal(rel)
		if err != nil {
			t.Fatal(err)
		}
		engine := Engine{
			Data:    t.TempDir(),
			Client:  "agy",
			Version: "0.4.21",
			Key:     hex.EncodeToString(pub),
		}
		folder := engine.folder()
		if err := os.MkdirAll(folder, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, rel.binary()), payload, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, engine.startFile()), descriptor, 0600); err != nil {
			t.Fatal(err)
		}
		if got := engine.ActiveVersion(); got != "0.4.22" {
			t.Fatalf("ActiveVersion() = %q, want %q", got, "0.4.22")
		}
		res := engine.Launch([]string{"watch"})
		if res.Ran {
			t.Fatalf("expected Ran=false on exec failure, got %+v", res)
		}
		if res.Err == nil {
			t.Fatalf("expected non-nil Err on exec failure, got %+v", res)
		}
		if res.Version != "0.4.22" {
			t.Fatalf("res.Version = %q, want %q", res.Version, "0.4.22")
		}
		if res.Code != 0 {
			t.Fatalf("res.Code = %d, want 0", res.Code)
		}
	})
}
