//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func extractSecretToolAccount(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "account" {
			return args[i+1]
		}
	}
	return ""
}

func TestLinuxKeyStoreSecretServiceFailFastWithoutFallback(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	// Explicit strict secret-service mode must fail fast without plaintext fallback.
	t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	dirs := paths{data: t.TempDir()}
	err := dirs.save(authorizationFile, sampleMembership("tok-must-not-write-plain"))
	if !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage when strict Secret Service unavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "Secret Service") {
		t.Fatalf("expected actionable Secret Service error message, got %q", err.Error())
	}
	if _, statErr := os.Stat(filepath.Join(dirs.data, authorizationFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("must not write plaintext fallback file when Secret Service is unavailable")
	}

	// Auto mode when BOTH D-Bus and machine-id are unavailable must also fail fast
	// without writing plaintext.
	t.Setenv(linuxKeystoreEnv, "")
	origPaths := linuxMachineIDPaths
	linuxMachineIDPaths = []string{filepath.Join(t.TempDir(), "missing-machine-id")}
	t.Cleanup(func() { linuxMachineIDPaths = origPaths })

	if err := dirs.save(authorizationFile, sampleMembership("tok-no-dbus-no-machine-id")); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage when both Secret Service and machine-id unavailable, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dirs.data, authorizationFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("must not write plaintext fallback file when both backends are unavailable")
	}
}

func TestLinuxKeyStoreHeadlessAutoFallbackMigratesLegacyPlaintext(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machineIDFile, []byte("0123456789abcdef0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	origPaths := linuxMachineIDPaths
	linuxMachineIDPaths = []string{machineIDFile}
	t.Cleanup(func() { linuxMachineIDPaths = origPaths })

	dirs := paths{data: t.TempDir()}
	secretToken := "legacy-headless-ssh-upload-token"
	want := sampleMembership(secretToken)
	legacyJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	memberPath := filepath.Join(dirs.data, authorizationFile)
	if err := os.WriteFile(memberPath, legacyJSON, 0600); err != nil {
		t.Fatal(err)
	}

	// Legacy plaintext user on headless Linux / SSH upgrades smoothly without
	// failing into "storage" state.
	var got membership
	if err := dirs.load(authorizationFile, &got); err != nil {
		t.Fatalf("headless legacy load failed: %v", err)
	}
	if got != want {
		t.Fatalf("headless legacy loaded mismatch: got %+v, want %+v", got, want)
	}

	onDisk, err := os.ReadFile(memberPath)
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnvelopeMagic(onDisk) || bytes.Contains(onDisk, []byte(secretToken)) {
		t.Fatalf("expected headless migrated file to be AEAD encrypted without plaintext token")
	}
	saltInfo, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile))
	if err != nil || saltInfo.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 %s after headless fallback, err=%v", linuxMachineSaltFile, err)
	}

	// Reloading after cache reset in a later desktop session (D-Bus present,
	// empty Secret Service) still finds and uses the existing .master.salt key.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	origLookPath := linuxSecretToolLookPath
	origRunner := linuxSecretToolRunner
	t.Cleanup(func() {
		linuxSecretToolLookPath = origLookPath
		linuxSecretToolRunner = origRunner
	})
	linuxSecretToolLookPath = func() (string, error) { return "/usr/bin/secret-tool", nil }
	linuxSecretToolRunner = func(_ context.Context, _ string, _ []byte, args ...string) ([]byte, []byte, int, error) {
		return nil, nil, 1, errors.New("not found")
	}
	resetMasterKeyCache()
	var reloaded membership
	if err := dirs.load(authorizationFile, &reloaded); err != nil || reloaded != want {
		t.Fatalf("reload after switching from headless to desktop session failed: %+v, err=%v", reloaded, err)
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

	var mu sync.Mutex
	stored := map[string][]byte{}
	var sawStoreStdin bool
	var sawClear bool
	linuxSecretToolRunner = func(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		if len(args) == 0 {
			return nil, nil, 1, errors.New("missing args")
		}
		account := extractSecretToolAccount(args)
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "lookup":
			val, ok := stored[account]
			if !ok || len(val) == 0 {
				return nil, nil, 1, errors.New("not found")
			}
			return bytes.Clone(val), nil, 0, nil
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
			stored[account] = bytes.Clone(bytes.TrimSpace(stdin))
			sawStoreStdin = true
			return nil, nil, 0, nil
		case "clear":
			delete(stored, account)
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

func TestLinuxKeyStoreConcurrentFirstMigrationDoesNotOverwriteKey(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	origLookPath := linuxSecretToolLookPath
	origRunner := linuxSecretToolRunner
	t.Cleanup(func() {
		linuxSecretToolLookPath = origLookPath
		linuxSecretToolRunner = origRunner
	})
	linuxSecretToolLookPath = func() (string, error) { return "/usr/bin/secret-tool", nil }

	var mu sync.Mutex
	stored := map[string][]byte{}
	var storeCalls atomic.Int32
	// Simulate real `secret-tool store` silently overwriting existing items.
	linuxSecretToolRunner = func(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		account := extractSecretToolAccount(args)
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "lookup":
			val, ok := stored[account]
			if !ok {
				return nil, nil, 1, errors.New("not found")
			}
			return bytes.Clone(val), nil, 0, nil
		case "store":
			storeCalls.Add(1)
			stored[account] = bytes.Clone(bytes.TrimSpace(stdin))
			return nil, nil, 0, nil
		case "clear":
			delete(stored, account)
			return nil, nil, 0, nil
		default:
			return nil, nil, 1, errors.New("unexpected")
		}
	}

	dirs := paths{data: t.TempDir()}
	wantMember := sampleMembership("tok-concurrent-migration")
	wantState := stateData{LastState: "sent", Sent: 99999, Interval: 300, Version: "0.4.20"}
	memberJSON, _ := json.Marshal(wantMember)
	stateJSON, _ := json.Marshal(wantState)
	if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), memberJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirs.data, stateFile), stateJSON, 0600); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			var m membership
			if err := dirs.load(authorizationFile, &m); err != nil {
				errs <- err
				return
			}
			if m != wantMember {
				errs <- errors.New("member mismatch")
				return
			}
			var s stateData
			if err := dirs.load(stateFile, &s); err != nil {
				errs <- err
				return
			}
			if s.LastState != wantState.LastState || s.Sent != wantState.Sent {
				errs <- errors.New("state mismatch")
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent migration error: %v", err)
	}

	if storeCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 secret-tool store call (no key overwrite), got %d", storeCalls.Load())
	}

	// Verify both migrated files still decrypt cleanly after clearing in-process cache.
	resetMasterKeyCache()
	var gotMember membership
	if err := dirs.load(authorizationFile, &gotMember); err != nil || gotMember != wantMember {
		t.Fatalf("post-migration member load failed: %+v, err=%v", gotMember, err)
	}
	var gotState stateData
	if err := dirs.load(stateFile, &gotState); err != nil || gotState.LastState != wantState.LastState {
		t.Fatalf("post-migration state load failed: %+v, err=%v", gotState, err)
	}
}

func TestLinuxKeyStoreDataDirIsolationAndStopSafety(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	origLookPath := linuxSecretToolLookPath
	origRunner := linuxSecretToolRunner
	t.Cleanup(func() {
		linuxSecretToolLookPath = origLookPath
		linuxSecretToolRunner = origRunner
	})
	linuxSecretToolLookPath = func() (string, error) { return "/usr/bin/secret-tool", nil }

	var mu sync.Mutex
	stored := map[string][]byte{}
	linuxSecretToolRunner = func(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		account := extractSecretToolAccount(args)
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "lookup":
			val, ok := stored[account]
			if !ok {
				return nil, nil, 1, errors.New("not found")
			}
			return bytes.Clone(val), nil, 0, nil
		case "store":
			stored[account] = bytes.Clone(bytes.TrimSpace(stdin))
			return nil, nil, 0, nil
		case "clear":
			delete(stored, account)
			return nil, nil, 0, nil
		default:
			return nil, nil, 1, errors.New("unexpected")
		}
	}

	dirsA := paths{data: filepath.Join(t.TempDir(), "instance-a")}
	dirsB := paths{data: filepath.Join(t.TempDir(), "instance-b")}
	wantA := sampleMembership("tok-instance-a")
	wantB := sampleMembership("tok-instance-b")

	if err := dirsA.save(authorizationFile, wantA); err != nil {
		t.Fatal(err)
	}
	if err := dirsB.save(authorizationFile, wantB); err != nil {
		t.Fatal(err)
	}
	acctA := storageKeyAccount(dirsA.data)
	acctB := storageKeyAccount(dirsB.data)
	if acctA == acctB || !strings.HasPrefix(acctA, storageKeyAccountPrefix) {
		t.Fatalf("expected distinct scoped accounts, got acctA=%q acctB=%q", acctA, acctB)
	}

	// Stopping instance A must NOT delete instance B's key.
	dirsA.stop("off")
	resetMasterKeyCache()
	var gotB membership
	if err := dirsB.load(authorizationFile, &gotB); err != nil || gotB != wantB {
		t.Fatalf("instance B load failed after instance A stop(): %+v, err=%v", gotB, err)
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
}
