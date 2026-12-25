//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLinuxKeyStoreSecretServiceFailFastWithoutFallback(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	dirs := paths{data: t.TempDir()}
	err := dirs.save(authorizationFile, sampleMembership("tok-must-not-write-plain"))
	if !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage when Secret Service unavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "Secret Service") {
		t.Fatalf("expected actionable Secret Service error message, got %q", err.Error())
	}
	if _, statErr := os.Stat(filepath.Join(dirs.data, authorizationFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("must not write plaintext fallback file when Secret Service is unavailable")
	}
}

func TestLinuxKeyStoreSecretServiceStdinAndRoundTrip(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	origLookPath := linuxSecretToolLookPath
	origRunner := linuxSecretToolRunner
	t.Cleanup(func() {
		linuxSecretToolLookPath = origLookPath
		linuxSecretToolRunner = origRunner
	})

	linuxSecretToolLookPath = func() (string, error) { return "/usr/bin/secret-tool", nil }

	var stored []byte
	var sawStoreStdin bool
	var sawClear bool
	linuxSecretToolRunner = func(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		if len(args) == 0 {
			return nil, nil, 1, errors.New("missing args")
		}
		switch args[0] {
		case "lookup":
			if len(stored) == 0 {
				return nil, nil, 1, errors.New("not found")
			}
			return bytes.Clone(stored), nil, 0, nil
		case "store":
			// Ensure secret is passed via stdin and NEVER in command-line args.
			if len(bytes.TrimSpace(stdin)) != masterKeySize*2 {
				t.Errorf("expected 64-hex-char key via stdin, got len=%d", len(stdin))
			}
			for _, arg := range args {
				if bytes.Contains([]byte(arg), bytes.TrimSpace(stdin)) {
					t.Errorf("secret key leaked into command-line args")
				}
			}
			stored = bytes.Clone(bytes.TrimSpace(stdin))
			sawStoreStdin = true
			return nil, nil, 0, nil
		case "clear":
			stored = nil
			sawClear = true
			return nil, nil, 0, nil
		default:
			return nil, nil, 1, errors.New("unexpected subcommand")
		}
	}

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-linux-secret-svc")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	if !sawStoreStdin {
		t.Fatalf("expected secret-tool store to be invoked with stdin")
	}

	resetMasterKeyCache()
	var got membership
	if err := dirs.load(authorizationFile, &got); err != nil || got != want {
		t.Fatalf("load failed: %+v, err=%v", got, err)
	}

	dirs.stop("off")
	if !sawClear || len(stored) != 0 {
		t.Fatalf("expected stop() to clear Secret Service key")
	}
}

func TestLinuxKeyStoreMachineBoundCompatMode(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machineIDFile, []byte("0123456789abcdef0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	origPaths := linuxMachineIDPaths
	linuxMachineIDPaths = []string{machineIDFile}
	t.Cleanup(func() { linuxMachineIDPaths = origPaths })

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-headless-machine")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("machine-bound save failed: %v", err)
	}

	saltInfo, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile))
	if err != nil {
		t.Fatalf("expected %s to exist: %v", linuxMachineSaltFile, err)
	}
	if saltInfo.Mode().Perm() != 0600 {
		t.Fatalf("salt mode = %o, want 0600", saltInfo.Mode().Perm())
	}

	resetMasterKeyCache()
	var got membership
	if err := dirs.load(authorizationFile, &got); err != nil || got != want {
		t.Fatalf("machine-bound load failed: %+v, err=%v", got, err)
	}

	// Changing machine-id simulates offline copy to another host -> must fail decryption.
	if err := os.WriteFile(machineIDFile, []byte("fedcba9876543210fedcba9876543210\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resetMasterKeyCache()
	var otherHost membership
	if err := dirs.load(authorizationFile, &otherHost); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected decryption failure on different machine-id, got %v", err)
	}

	// stop() removes .master.salt as well.
	dirs.stop("off")
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s removed on stop(), got err=%v", linuxMachineSaltFile, err)
	}

	// Unsupported keystore mode is rejected.
	t.Setenv(linuxKeystoreEnv, "plaintext")
	if err := dirs.save(stateFile, stateData{}); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage for unsupported keystore mode, got %v", err)
	}
	_ = slices.Contains([]string{linuxKeystoreMachine}, linuxKeystoreMachine)
}
