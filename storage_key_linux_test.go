//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func setupMockMachineID(t *testing.T, id string) string {
	t.Helper()
	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machineIDFile, []byte(id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	origPaths := linuxMachineIDPaths
	linuxMachineIDPaths = []string{machineIDFile}
	t.Cleanup(func() { linuxMachineIDPaths = origPaths })
	return machineIDFile
}

func setupMockSecretTool(t *testing.T) (stored map[string][]byte, storeCalls *atomic.Int32, lookupCalls *atomic.Int32, clearCalls *atomic.Int32) {
	t.Helper()
	origLookPath := linuxSecretToolLookPath
	origRunner := linuxSecretToolRunner
	t.Cleanup(func() {
		linuxSecretToolLookPath = origLookPath
		linuxSecretToolRunner = origRunner
	})
	linuxSecretToolLookPath = func() (string, error) { return "/usr/bin/secret-tool", nil }

	var mu sync.Mutex
	stored = map[string][]byte{}
	storeCalls = &atomic.Int32{}
	lookupCalls = &atomic.Int32{}
	clearCalls = &atomic.Int32{}

	linuxSecretToolRunner = func(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		if len(args) == 0 {
			return nil, nil, 1, errors.New("missing args")
		}
		account := extractSecretToolAccount(args)
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "lookup":
			lookupCalls.Add(1)
			val, ok := stored[account]
			if !ok || len(val) == 0 {
				return nil, nil, 1, errors.New("not found")
			}
			return bytes.Clone(val), nil, 0, nil
		case "store":
			storeCalls.Add(1)
			stored[account] = bytes.Clone(bytes.TrimSpace(stdin))
			return nil, nil, 0, nil
		case "clear":
			clearCalls.Add(1)
			delete(stored, account)
			return nil, nil, 0, nil
		default:
			return nil, nil, 1, errors.New("unexpected subcommand")
		}
	}
	return stored, storeCalls, lookupCalls, clearCalls
}

func assertKeystoreBackendFile(t *testing.T, dataDir, want string) {
	t.Helper()
	path := filepath.Join(dataDir, linuxKeystoreBackendFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", linuxKeystoreBackendFile, err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("%s mode = %o, want 0600", linuxKeystoreBackendFile, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(raw)); got != want {
		t.Fatalf("%s content = %q, want %q", linuxKeystoreBackendFile, got, want)
	}
}

func TestLinuxKeyStoreDesktopToHeadlessFailClosed(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-desktop-pinned")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("desktop save failed: %v", err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("did not expect %s after desktop init, got err=%v", linuxMachineSaltFile, err)
	}

	// Switch to headless environment (no D-Bus) and clear in-process key cache.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	resetMasterKeyCache()

	var loaded membership
	loadErr := dirs.load(authorizationFile, &loaded)
	if !errors.Is(loadErr, invalidStorage) {
		t.Fatalf("headless load on desktop-bound dir expected invalidStorage, got %v", loadErr)
	}
	for _, wantSubstr := range []string{"Secret Service", "agy-usage stop --consent", linuxKeystoreEnv + "=" + linuxKeystoreMachine} {
		if !strings.Contains(loadErr.Error(), wantSubstr) {
			t.Fatalf("headless load error %q missing %q", loadErr.Error(), wantSubstr)
		}
	}

	saveErr := dirs.save(stateFile, stateData{LastState: "sent"})
	if !errors.Is(saveErr, invalidStorage) {
		t.Fatalf("headless save on desktop-bound dir expected invalidStorage, got %v", saveErr)
	}
	for _, wantSubstr := range []string{"Secret Service", "agy-usage stop --consent", linuxKeystoreEnv + "=" + linuxKeystoreMachine} {
		if !strings.Contains(saveErr.Error(), wantSubstr) {
			t.Fatalf("headless save error %q missing %q", saveErr.Error(), wantSubstr)
		}
	}
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("must not create %s when desktop-bound dir fails closed, err=%v", linuxMachineSaltFile, err)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, stateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("must not write %s when desktop-bound dir fails closed, err=%v", stateFile, err)
	}

	// Restoring D-Bus recovers cleanly without corruption.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	resetMasterKeyCache()
	var recovered membership
	if err := dirs.load(authorizationFile, &recovered); err != nil || recovered != want {
		t.Fatalf("load after restoring D-Bus failed: %+v, err=%v", recovered, err)
	}
	if err := dirs.save(stateFile, stateData{LastState: "sent"}); err != nil {
		t.Fatalf("save after restoring D-Bus failed: %v", err)
	}
}

func TestLinuxKeyStoreLegacyDesktopDirUpgradeFailClosedAndBackfill(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-pre-upgrade-desktop")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("initial desktop save failed: %v", err)
	}
	// Remove .keystore-backend to simulate a pre-upgrade desktop directory
	// (AEAD-encrypted membership.dat, no .keystore-backend, no .master.salt).
	if err := os.Remove(filepath.Join(dirs.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}

	// In headless mode, both save(stateFile) and load(authorizationFile) must fail closed.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	resetMasterKeyCache()

	if err := dirs.save(stateFile, stateData{LastState: "waiting"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "Secret Service") {
		t.Fatalf("pre-upgrade desktop dir headless save expected Secret Service invalidStorage, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pre-upgrade desktop dir must not create %s on headless save, err=%v", linuxMachineSaltFile, err)
	}
	var loaded membership
	if err := dirs.load(authorizationFile, &loaded); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "Secret Service") {
		t.Fatalf("pre-upgrade desktop dir headless load expected Secret Service invalidStorage, got %v", err)
	}

	// Restoring D-Bus decrypts the existing file and auto-backfills .keystore-backend.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	resetMasterKeyCache()
	if err := dirs.load(authorizationFile, &loaded); err != nil || loaded != want {
		t.Fatalf("pre-upgrade desktop dir load after restoring D-Bus failed: %+v, err=%v", loaded, err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)
}

func TestLinuxKeyStoreHeadlessAutoPinsMachineAcrossDesktopReturnAndBackfill(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	_, storeCalls, lookupCalls, _ := setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-headless-fresh")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("fresh headless save failed: %v", err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); err != nil {
		t.Fatalf("expected %s after fresh headless init: %v", linuxMachineSaltFile, err)
	}

	// Switching to a desktop session must keep using machine backend without
	// invoking secret-tool lookup or store.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	resetMasterKeyCache()
	var got membership
	if err := dirs.load(authorizationFile, &got); err != nil || got != want {
		t.Fatalf("load in desktop session after headless init failed: %+v, err=%v", got, err)
	}
	if err := dirs.save(stateFile, stateData{LastState: "sent"}); err != nil {
		t.Fatalf("save in desktop session after headless init failed: %v", err)
	}
	if storeCalls.Load() != 0 || lookupCalls.Load() != 0 {
		t.Fatalf("expected zero secret-tool calls for machine-bound dir, got store=%d lookup=%d", storeCalls.Load(), lookupCalls.Load())
	}

	// Simulate pre-upgrade headless dir (has .master.salt, missing .keystore-backend):
	// load must backfill .keystore-backend = machine.
	if err := os.Remove(filepath.Join(dirs.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}
	resetMasterKeyCache()
	var backfilled membership
	if err := dirs.load(authorizationFile, &backfilled); err != nil || backfilled != want {
		t.Fatalf("pre-upgrade headless load failed: %+v, err=%v", backfilled, err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)
}

func TestLinuxKeyStoreStopClearsBackendMetadataAndAllowsReinit(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	stored, _, _, clearCalls := setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	dirs := paths{data: t.TempDir()}
	if err := dirs.save(authorizationFile, sampleMembership("tok-desktop-before-stop")); err != nil {
		t.Fatal(err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)

	dirs.stop("off")
	if clearCalls.Load() == 0 || len(stored) != 0 {
		t.Fatalf("expected stop() to clear Secret Service key")
	}
	if _, err := os.Stat(filepath.Join(dirs.data, linuxKeystoreBackendFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s removed on stop(), got err=%v", linuxKeystoreBackendFile, err)
	}

	// Re-initialize cleanly in headless mode after stop().
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	resetMasterKeyCache()
	if err := dirs.save(authorizationFile, sampleMembership("tok-headless-after-stop")); err != nil {
		t.Fatalf("headless re-init after stop() failed: %v", err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)

	dirs.stop("off")
	if _, err := os.Stat(filepath.Join(dirs.data, linuxKeystoreBackendFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s removed on second stop(), got err=%v", linuxKeystoreBackendFile, err)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s removed on second stop(), got err=%v", linuxMachineSaltFile, err)
	}
}

func TestLinuxKeyStoreExplicitModeConflictRejected(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	_, storeCalls, _, _ := setupMockSecretTool(t)

	// 1. Secret-service-bound dir rejects explicit machine mode.
	t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	ssDir := paths{data: t.TempDir()}
	if err := ssDir.save(authorizationFile, sampleMembership("tok-ss-conflict")); err != nil {
		t.Fatal(err)
	}

	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	resetMasterKeyCache()
	var m membership
	if err := ssDir.load(authorizationFile, &m); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected conflict invalidStorage on load, got %v", err)
	}
	if err := ssDir.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "agy-usage stop --consent") {
		t.Fatalf("expected conflict invalidStorage with stop guidance on save, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(ssDir.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("must not create %s on explicit mode conflict, err=%v", linuxMachineSaltFile, err)
	}
	assertKeystoreBackendFile(t, ssDir.data, linuxKeystoreSecretSvc)

	// Also verify pre-upgrade desktop dir (missing .keystore-backend) rejects explicit machine mode.
	if err := os.Remove(filepath.Join(ssDir.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}
	resetMasterKeyCache()
	if err := ssDir.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected pre-upgrade desktop dir to reject explicit machine mode, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(ssDir.data, linuxMachineSaltFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("must not create %s on pre-upgrade mode conflict, err=%v", linuxMachineSaltFile, err)
	}

	// 2. Machine-bound dir rejects explicit secret-service mode.
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	mDir := paths{data: t.TempDir()}
	if err := mDir.save(authorizationFile, sampleMembership("tok-machine-conflict")); err != nil {
		t.Fatal(err)
	}
	storesBefore := storeCalls.Load()

	t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
	resetMasterKeyCache()
	if err := mDir.load(authorizationFile, &m); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected conflict invalidStorage on machine dir with secret-service mode, got %v", err)
	}
	if err := mDir.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected conflict invalidStorage on machine dir save with secret-service mode, got %v", err)
	}
	if storeCalls.Load() != storesBefore {
		t.Fatalf("must not call secret-tool store on explicit mode conflict")
	}

	// Pre-upgrade machine dir (missing .keystore-backend, has .master.salt) also rejects explicit secret-service mode.
	if err := os.Remove(filepath.Join(mDir.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}
	resetMasterKeyCache()
	if err := mDir.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected pre-upgrade machine dir to reject explicit secret-service mode, got %v", err)
	}
	if storeCalls.Load() != storesBefore {
		t.Fatalf("must not call secret-tool store on pre-upgrade machine dir conflict")
	}
}

func TestLinuxKeyStoreBackendMetadataHardening(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	// 1. Symlink .keystore-backend must be rejected fail-closed.
	symDir := paths{data: t.TempDir()}
	decoy := filepath.Join(t.TempDir(), "decoy-backend")
	if err := os.WriteFile(decoy, []byte(linuxKeystoreMachine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(symDir.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}
	if err := symDir.save(authorizationFile, sampleMembership("tok-sym-backend")); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage for symlink %s, got %v", linuxKeystoreBackendFile, err)
	}

	// 2. Corrupted .keystore-backend content must be rejected fail-closed.
	badDir := paths{data: t.TempDir()}
	if err := os.WriteFile(filepath.Join(badDir.data, linuxKeystoreBackendFile), []byte("plaintext\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := badDir.save(authorizationFile, sampleMembership("tok-bad-backend")); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage for corrupted %s, got %v", linuxKeystoreBackendFile, err)
	}
}

func TestLinuxKeyStoreConcurrentAutoInitAndBackfill(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	_, storeCalls, _, _ := setupMockSecretTool(t)
	t.Setenv(linuxKeystoreEnv, "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")

	dirs := paths{data: t.TempDir()}
	wantMember := sampleMembership("tok-concurrent-auto")
	if err := dirs.save(authorizationFile, wantMember); err != nil {
		t.Fatal(err)
	}
	if storeCalls.Load() != 1 {
		t.Fatalf("expected 1 store call, got %d", storeCalls.Load())
	}

	// Concurrent auto-init on a fresh directory creates exactly 1 key and 1 backend file.
	freshDirs := paths{data: t.TempDir()}
	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	storesBefore := storeCalls.Load()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := freshDirs.save(stateFile, stateData{LastState: "sent"}); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent auto init error: %v", err)
	}
	if got := storeCalls.Load() - storesBefore; got != 1 {
		t.Fatalf("expected exactly 1 secret-tool store call during concurrent auto init, got %d", got)
	}
	assertKeystoreBackendFile(t, freshDirs.data, linuxKeystoreSecretSvc)

	// Concurrent backfill on a pre-upgrade desktop directory (no .keystore-backend).
	if err := os.Remove(filepath.Join(dirs.data, linuxKeystoreBackendFile)); err != nil {
		t.Fatal(err)
	}
	resetMasterKeyCache()
	startBackfill := make(chan struct{})
	backfillErrs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBackfill
			var m membership
			if err := dirs.load(authorizationFile, &m); err != nil {
				backfillErrs <- err
				return
			}
			if m != wantMember {
				backfillErrs <- errors.New("membership mismatch during concurrent backfill")
			}
		}()
	}
	close(startBackfill)
	wg.Wait()
	close(backfillErrs)
	for err := range backfillErrs {
		t.Fatalf("concurrent backfill error: %v", err)
	}
	assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)
}

func TestLinuxMigrateLegacyStoragePreUpgradeNoDeadlock(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")

	runWithTimeout := func(t *testing.T, fn func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("migrateLegacyStorage deadlocked re-entering storageKeyCreateMu")
			return nil
		}
	}

	t.Run("pre-upgrade machine salt without backend backfills and fails closed without deadlock", func(t *testing.T) {
		t.Setenv(linuxKeystoreEnv, "")
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
		resetMasterKeyCache()

		dirs := paths{data: filepath.Join(t.TempDir(), "pre-upgrade-machine")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		// Simulate pre-upgrade Linux directory: .master.salt exists, .keystore-backend does not.
		saltHex := strings.Repeat("a", linuxMachineSaltLen*2)
		if err := os.WriteFile(filepath.Join(dirs.data, linuxMachineSaltFile), []byte(saltHex), 0600); err != nil {
			t.Fatal(err)
		}
		st := stateData{LastState: "sent", Sent: 12345, Interval: 300, Version: "0.4.17"}
		plainState, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dirs.data, stateFile)
		if err := os.WriteFile(statePath, plainState, 0600); err != nil {
			t.Fatal(err)
		}

		err = runWithTimeout(t, func() error {
			return dirs.migrateLegacyStorage(stateFile, st)
		})
		if !errors.Is(err, invalidStorage) {
			t.Fatalf("migrateLegacyStorage with existing .master.salt = %v, want invalidStorage", err)
		}
		assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)
		if raw, readErr := os.ReadFile(statePath); readErr != nil || !bytes.Equal(raw, plainState) {
			t.Fatalf("state.dat was modified after rejected migration: err=%v", readErr)
		}
	})

	t.Run("pre-upgrade secret-service key without backend backfills and fails closed without deadlock", func(t *testing.T) {
		setupMockSecretTool(t)
		t.Setenv(linuxKeystoreEnv, "")
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
		resetMasterKeyCache()

		dirs := paths{data: filepath.Join(t.TempDir(), "pre-upgrade-ss")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		// Seed Secret Service key via save, then strip .keystore-backend and encrypted files
		// to simulate a pre-upgrade Secret Service directory encountering a plaintext file.
		if err := dirs.save(authorizationFile, sampleMembership("tok-pre-upgrade-ss")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dirs.data, linuxKeystoreBackendFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dirs.data, authorizationFile)); err != nil {
			t.Fatal(err)
		}
		resetMasterKeyCache()

		st := stateData{LastState: "sent", Sent: 23456, Interval: 300, Version: "0.4.17"}
		plainState, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dirs.data, stateFile)
		if err := os.WriteFile(statePath, plainState, 0600); err != nil {
			t.Fatal(err)
		}

		err = runWithTimeout(t, func() error {
			return dirs.migrateLegacyStorage(stateFile, st)
		})
		if !errors.Is(err, invalidStorage) {
			t.Fatalf("migrateLegacyStorage with existing Secret Service key = %v, want invalidStorage", err)
		}
		assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)
		if raw, readErr := os.ReadFile(statePath); readErr != nil || !bytes.Equal(raw, plainState) {
			t.Fatalf("state.dat was modified after rejected migration: err=%v", readErr)
		}
	})

	t.Run("pure legacy plaintext directory migrates, writes backend metadata, and seals without deadlock", func(t *testing.T) {
		t.Setenv(linuxKeystoreEnv, "")
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
		resetMasterKeyCache()

		dirs := paths{data: filepath.Join(t.TempDir(), "pure-legacy-linux")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-pure-legacy-linux")
		st := stateData{LastState: "sent", Sent: 34567, Interval: 300, Version: "0.4.17"}
		plainMember, _ := json.Marshal(member)
		plainState, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, stateFile), plainState, 0600); err != nil {
			t.Fatal(err)
		}

		err := runWithTimeout(t, func() error {
			return dirs.migrateLegacyStorage(authorizationFile, member)
		})
		if err != nil {
			t.Fatalf("migrateLegacyStorage on pure legacy directory failed: %v", err)
		}
		assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)
		if !dirs.hasValidStorageSeal() {
			t.Fatal("expected valid storage-sealed.dat after pure legacy migration")
		}
		for _, name := range []string{authorizationFile, stateFile} {
			raw, readErr := os.ReadFile(filepath.Join(dirs.data, name))
			if readErr != nil {
				t.Fatalf("read %s: %v", name, readErr)
			}
			if !hasEnvelopeMagic(raw) {
				t.Fatalf("expected %s to be encrypted after migration", name)
			}
		}
	})
}

func TestLinuxMigrateLegacyStorageSecondaryErrorsBlockSeal(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	t.Run("secondary save failure returns error and skips storage seal", func(t *testing.T) {
		resetMasterKeyCache()
		origRename := renameFile
		t.Cleanup(func() { renameFile = origRename })

		dirs := paths{data: filepath.Join(t.TempDir(), "secondary-save-fail")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-secondary-save-fail")
		st := stateData{LastState: "sent", Sent: 101, Interval: 300, Version: "0.4.17"}
		plainMember, _ := json.Marshal(member)
		plainState, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dirs.data, stateFile)
		if err := os.WriteFile(statePath, plainState, 0600); err != nil {
			t.Fatal(err)
		}

		renameFile = func(oldpath, newpath string) error {
			if filepath.Base(newpath) == stateFile {
				return errors.New("simulated secondary save failure")
			}
			return os.Rename(oldpath, newpath)
		}

		err := dirs.migrateLegacyStorage(authorizationFile, member)
		if !errors.Is(err, invalidStorage) {
			t.Fatalf("expected invalidStorage on secondary save failure, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("storage-sealed.dat must not be written on secondary save failure, statErr=%v", statErr)
		}
		if dirs.hasValidStorageSeal() {
			t.Fatal("hasValidStorageSeal() must be false after secondary save failure")
		}
		if raw, readErr := os.ReadFile(statePath); readErr != nil || !bytes.Equal(raw, plainState) {
			t.Fatalf("failed secondary state file should remain unchanged, err=%v", readErr)
		}
	})

	t.Run("secondary non-ErrNotExist read failure returns error and skips storage seal", func(t *testing.T) {
		resetMasterKeyCache()
		dirs := paths{data: filepath.Join(t.TempDir(), "secondary-read-fail")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-secondary-read-fail")
		plainMember, _ := json.Marshal(member)
		memberPath := filepath.Join(dirs.data, authorizationFile)
		if err := os.WriteFile(memberPath, plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		decoy := filepath.Join(t.TempDir(), "decoy-state.dat")
		if err := os.WriteFile(decoy, []byte(`{"last_state":"sent"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(decoy, filepath.Join(dirs.data, stateFile)); err != nil {
			t.Fatal(err)
		}

		err := dirs.migrateLegacyStorage(authorizationFile, member)
		if !errors.Is(err, invalidStorage) {
			t.Fatalf("expected invalidStorage on symlink secondary file, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("storage-sealed.dat must not be written on secondary read failure, statErr=%v", statErr)
		}
		if raw, readErr := os.ReadFile(memberPath); readErr != nil || !bytes.Equal(raw, plainMember) {
			t.Fatalf("primary file should not be modified when secondary pre-check fails, err=%v", readErr)
		}
	})
}

func TestLinuxMigrateLegacyStorageBusinessLockCoordination(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	t.Run("waits for held business lock and preserves concurrent secondary write", func(t *testing.T) {
		resetMasterKeyCache()
		dirs := paths{data: filepath.Join(t.TempDir(), "biz-lock-wait")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-biz-lock-wait")
		oldState := stateData{LastState: "waiting", Sent: 111, Interval: 300, Version: "0.4.17"}
		newState := stateData{LastState: "sent", Sent: 222, Interval: 300, Version: "0.4.20"}
		plainMember, _ := json.Marshal(member)
		oldStateJSON, _ := json.Marshal(oldState)
		newStateJSON, _ := json.Marshal(newState)
		if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dirs.data, stateFile)
		if err := os.WriteFile(statePath, oldStateJSON, 0600); err != nil {
			t.Fatal(err)
		}

		unlockSync, err := dirs.tryLockNamed(syncLockFile)
		if err != nil {
			t.Fatalf("acquire syncLockFile: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			done <- dirs.migrateLegacyStorage(authorizationFile, member)
		}()

		time.Sleep(35 * time.Millisecond)
		if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
			unlockSync()
			t.Fatalf("migration must not seal while sync.lock is held, statErr=%v", statErr)
		}

		// Simulate concurrent business write completing before releasing sync.lock.
		if err := os.WriteFile(statePath, newStateJSON, 0600); err != nil {
			unlockSync()
			t.Fatal(err)
		}
		unlockSync()

		select {
		case migErr := <-done:
			if migErr != nil {
				t.Fatalf("migrateLegacyStorage failed after sync.lock release: %v", migErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for migrateLegacyStorage after releasing sync.lock")
		}

		if !dirs.hasValidStorageSeal() {
			t.Fatal("expected valid storage-sealed.dat after migration completed")
		}
		var gotState stateData
		if err := dirs.load(stateFile, &gotState); err != nil {
			t.Fatalf("load migrated stateFile: %v", err)
		}
		if gotState.Sent != newState.Sent || gotState.LastState != newState.LastState {
			t.Fatalf("concurrent write was clobbered: got %+v, want %+v", gotState, newState)
		}
	})

	t.Run("returns busy error without sealing when secondary business lock stays held", func(t *testing.T) {
		resetMasterKeyCache()
		origTimeout := stateLockTimeout
		stateLockTimeout = 40 * time.Millisecond
		t.Cleanup(func() { stateLockTimeout = origTimeout })

		dirs := paths{data: filepath.Join(t.TempDir(), "biz-lock-timeout")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-biz-lock-timeout")
		st := stateData{LastState: "sent", Sent: 333, Interval: 300, Version: "0.4.17"}
		plainMember, _ := json.Marshal(member)
		plainState, _ := json.Marshal(st)
		memberPath := filepath.Join(dirs.data, authorizationFile)
		if err := os.WriteFile(memberPath, plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, stateFile), plainState, 0600); err != nil {
			t.Fatal(err)
		}

		unlockSync, err := dirs.tryLockNamed(syncLockFile)
		if err != nil {
			t.Fatalf("acquire syncLockFile: %v", err)
		}
		defer unlockSync()

		if err := dirs.migrateLegacyStorage(authorizationFile, member); !errors.Is(err, errLockTimeout) {
			t.Fatalf("expected errLockTimeout when sync.lock stays held, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("storage-sealed.dat must not be written on lock timeout, statErr=%v", statErr)
		}
		if raw, readErr := os.ReadFile(memberPath); readErr != nil || !bytes.Equal(raw, plainMember) {
			t.Fatalf("primary file should remain plaintext on lock timeout, err=%v", readErr)
		}
	})

	t.Run("two callers holding distinct outer business locks do not deadlock", func(t *testing.T) {
		resetMasterKeyCache()
		origTimeout := stateLockTimeout
		stateLockTimeout = 60 * time.Millisecond
		t.Cleanup(func() { stateLockTimeout = origTimeout })

		dirs := paths{data: filepath.Join(t.TempDir(), "biz-lock-nodeadlock")}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		member := sampleMembership("tok-biz-lock-nodeadlock")
		st := stateData{LastState: "sent", Sent: 444, Interval: 300, Version: "0.4.17"}
		plainMember, _ := json.Marshal(member)
		plainState, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), plainMember, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, stateFile), plainState, 0600); err != nil {
			t.Fatal(err)
		}

		unlockMember, err := dirs.tryLockNamed(membershipLockFile)
		if err != nil {
			t.Fatalf("acquire membershipLockFile: %v", err)
		}
		defer unlockMember()
		unlockSync, err := dirs.tryLockNamed(syncLockFile)
		if err != nil {
			t.Fatalf("acquire syncLockFile: %v", err)
		}
		defer unlockSync()

		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			errs <- dirs.migrateLegacyStorage(authorizationFile, member)
		}()
		go func() {
			<-start
			errs <- dirs.migrateLegacyStorage(stateFile, st)
		}()
		close(start)

		for i := 0; i < 2; i++ {
			select {
			case err := <-errs:
				if !errors.Is(err, errLockTimeout) {
					t.Fatalf("expected errLockTimeout on cross-lock contention, got %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("deadlock detected when two callers hold distinct outer business locks")
			}
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("storage-sealed.dat must not be written after cross-lock timeout, statErr=%v", statErr)
		}
	})
}

func TestLinuxSealedDirForgedPlaintextStillFailsClosed(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	resetMasterKeyCache()

	dirs := paths{data: filepath.Join(t.TempDir(), "sealed-forged-plaintext")}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	member := sampleMembership("tok-sealed-forged")
	plainMember, _ := json.Marshal(member)
	if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), plainMember, 0600); err != nil {
		t.Fatal(err)
	}
	var loadedMember membership
	if err := dirs.load(authorizationFile, &loadedMember); err != nil || loadedMember != member {
		t.Fatalf("initial legacy migration load failed: %+v, err=%v", loadedMember, err)
	}
	if !dirs.hasValidStorageSeal() {
		t.Fatal("expected valid storage-sealed.dat after migration")
	}

	// Inject forged plaintext stateFile and anchorFile into the sealed directory.
	forgedState, _ := json.Marshal(stateData{LastState: "sent", Sent: 999, Interval: 300, Version: "0.4.20"})
	statePath := filepath.Join(dirs.data, stateFile)
	if err := os.WriteFile(statePath, forgedState, 0600); err != nil {
		t.Fatal(err)
	}
	forgedAnchor, _ := json.Marshal(anchorBook{Login: anchorBinding(account)})
	anchorPath := filepath.Join(dirs.data, anchorFile)
	if err := os.WriteFile(anchorPath, forgedAnchor, 0600); err != nil {
		t.Fatal(err)
	}

	var gotState stateData
	if err := dirs.load(stateFile, &gotState); !errors.Is(err, invalidStorage) {
		t.Fatalf("dirs.load on forged plaintext in sealed dir = %v, want invalidStorage", err)
	}
	if raw, readErr := os.ReadFile(statePath); readErr != nil || !bytes.Equal(raw, forgedState) {
		t.Fatalf("forged state.dat was modified after rejected load: err=%v", readErr)
	}

	var gotAnchor anchorBook
	if migrated, err := dirs.loadMigrating(anchorFile, &gotAnchor); !errors.Is(err, invalidStorage) || migrated {
		t.Fatalf("dirs.loadMigrating on forged plaintext in sealed dir = (%v, %v), want (false, invalidStorage)", migrated, err)
	}
	if raw, readErr := os.ReadFile(anchorPath); readErr != nil || !bytes.Equal(raw, forgedAnchor) {
		t.Fatalf("forged anchors.json was modified after rejected loadMigrating: err=%v", readErr)
	}
}

func seedFullLegacyPlaintextDir(t *testing.T, dirs paths, member membership, now time.Time) {
	t.Helper()
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	writePlain := func(name string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, name), raw, 0600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	writePlain(authorizationFile, member)
	writePlain(stateFile, stateData{
		LastState: "sent",
		Sent:      now.Add(-time.Hour).UnixMilli(),
		Interval:  300,
		Version:   "0.4.17",
	})
	writePlain(historyFile, bookFile{
		Binding: digest(member.Upload),
		Pools: map[string][]bookWindow{
			"gemini": {
				{
					Start: now.Add(-2 * time.Hour).UnixMilli(),
					End:   now.Add(-time.Minute).UnixMilli(),
					amount: amount{
						Input:  0.75,
						Output: 0.50,
					},
				},
			},
		},
	})
	proofID := digest("legacy-desktop-resp-1")
	writePlain(anchorFile, anchorBook{
		Login: anchorBinding(account),
		Proofs: map[string]desktopProof{
			proofID: {
				Owner: digest(proofID + account),
				From:  now.Add(-10 * time.Minute).UnixNano(),
				At:    now.Add(-9 * time.Minute).UnixNano(),
				Until: now.Add(-8 * time.Minute).UnixNano(),
			},
		},
	})
	writePlain(quotaCacheFile, quotaCache{
		At:      now.UnixMilli(),
		Raw:     `{"models":[]}`,
		Binding: member.localBinding(account),
	})
	writePlain(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: map[string]call{
			"legacy-call-1": {
				ID:     "legacy-call-1",
				Model:  "gemini-2.5-pro",
				At:     now.Add(-5 * time.Minute).UTC(),
				tokens: tokens{Input: 120, Output: 30},
			},
		},
	})
}

func assertAllLegacyLedgersMigratedAndPreserved(t *testing.T, dirs paths, member membership) {
	t.Helper()
	if !dirs.hasValidStorageSeal() {
		t.Fatal("expected valid storage-sealed.dat after migration")
	}
	for _, name := range []string{authorizationFile, stateFile, historyFile, anchorFile, quotaCacheFile, verifiedCallsFile} {
		if !fileHasEnvelopeMagic(filepath.Join(dirs.data, name)) {
			t.Fatalf("expected %s to be AEAD-encrypted after migration", name)
		}
	}
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) == 0 {
		t.Fatalf("loadMemberships after migration failed: slots=%d err=%v", len(store.Slots), err)
	}
	if _, _, ok := store.slotForLogin(account); !ok {
		t.Fatal("expected account membership slot to be preserved")
	}
	st, _, err := dirs.loadSlotState(loginSlotKey(account), true)
	if err != nil || st.Sent == 0 {
		t.Fatalf("expected state.dat to be preserved, got %+v err=%v", st, err)
	}
	book := dirs.loadBookForSlot(member, loginSlotKey(account))
	if book == nil || len(book.Pools["gemini"]) == 0 {
		t.Fatalf("expected history.json pool window to be preserved, got %+v", book)
	}
	anchors := dirs.loadAnchors()
	if len(anchors.Proofs) == 0 {
		t.Fatalf("expected anchors.json proofs to be preserved, got %+v", anchors)
	}
	if cached, ok := dirs.readCachedQuota(member, account, time.Hour); !ok || cached.Raw == "" {
		t.Fatalf("expected quota.json cache to be preserved, got ok=%v cached=%+v", ok, cached)
	}
	vc, ok := dirs.loadVerifiedCalls()
	if !ok || len(vc.Calls) == 0 {
		t.Fatalf("expected verified-calls.json calls to be preserved, got ok=%v vc=%+v", ok, vc)
	}
}

func TestLinuxLegacyPlaintextUpgradeNoSelfConflict(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	t.Run("syncRun migrates all six plaintext files without self-conflict timeout", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		family := newFakeFamily(now)
		server := httptest.NewServer(family)
		t.Cleanup(server.Close)

		dirs := testPaths(t)
		stubIdentity(t, account)
		member := membership{
			Server: server.URL,
			Scope:  scope{CLI: true, Desktop: true},
			redemption: redemption{
				Permit: family.permit,
				Upload: family.upload,
			},
		}
		seedFullLegacyPlaintextDir(t, dirs, member, now)

		started := time.Now()
		st := dirs.syncRun(false)
		elapsed := time.Since(started)
		if elapsed >= 2*time.Second {
			t.Fatalf("syncRun took %v on legacy plaintext dir (possible lock self-conflict)", elapsed)
		}
		if st.State == "storage" || st.State == "busy" || st.State == "off" {
			t.Fatalf("syncRun failed on legacy plaintext dir: %+v", st)
		}
		assertAllLegacyLedgersMigratedAndPreserved(t, dirs, member)
	})

	newAccountMember := func(now time.Time, seed string) membership {
		return membership{
			Server: "https://example.invalid",
			Scope:  scope{CLI: true, Desktop: true},
			redemption: redemption{
				Permit: testPermit(now),
				Upload: digest(seed),
			},
		}
	}

	t.Run("stopTargetWithConsent migrates without self-conflict or wiping ledgers", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := newAccountMember(now, "tok-legacy-stop-target")
		seedFullLegacyPlaintextDir(t, dirs, member, now)

		started := time.Now()
		st := dirs.stopTargetWithConsent(true, "unbound-other@example.com", false)
		elapsed := time.Since(started)
		if elapsed >= 2*time.Second {
			t.Fatalf("stopTargetWithConsent took %v on legacy plaintext dir (possible lock self-conflict)", elapsed)
		}
		if st.State != "identity" {
			t.Fatalf("stopTargetWithConsent(unbound) = %+v, want State=identity (must not fall through to stopAll)", st)
		}
		assertAllLegacyLedgersMigratedAndPreserved(t, dirs, member)
	})

	t.Run("guard under desktop-evidence.lock and quota.lock migrates without self-conflict", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)

		// 1. recordDesktopAtGuarded with plain guard closure on legacy plaintext dir.
		resetMasterKeyCache()
		dirs1 := testPaths(t)
		stubIdentity(t, account)
		member1 := newAccountMember(now, "tok-legacy-record-desktop")
		seedFullLegacyPlaintextDir(t, dirs1, member1, now)
		root1 := filepath.Join(dirs1.roaming, "Antigravity")
		writeDesktopProfile(t, dirs1, account)
		writeDesktopLog(t, dirs1, "boot\n")
		guard1 := func(d paths) error { return d.guard(member1, account, now) }
		started := time.Now()
		if err := dirs1.recordDesktopAtGuarded(context.Background(), root1, guard1, account, "conv-legacy-1", 1, 0, "PreInvocation", now); err != nil {
			t.Fatalf("recordDesktopAtGuarded failed on legacy plaintext dir: %v", err)
		}
		if elapsed := time.Since(started); elapsed >= 2*time.Second {
			t.Fatalf("recordDesktopAtGuarded took %v (possible lock self-conflict)", elapsed)
		}
		assertAllLegacyLedgersMigratedAndPreserved(t, dirs1, member1)

		// 2. persistDesktopLogEntries with plain guard closure on legacy plaintext dir.
		resetMasterKeyCache()
		dirs2 := testPaths(t)
		stubIdentity(t, account)
		member2 := newAccountMember(now, "tok-legacy-persist-log")
		seedFullLegacyPlaintextDir(t, dirs2, member2, now)
		root2 := filepath.Join(dirs2.roaming, "Antigravity")
		writeDesktopProfile(t, dirs2, account)
		guard2 := func(d paths) error { return d.guard(member2, account, now) }
		started = time.Now()
		if err := dirs2.persistDesktopLogEntries(context.Background(), root2, guard2, account, anchorBinding(account), map[string]time.Time{"resp-legacy-log-1": now}, now); err != nil {
			t.Fatalf("persistDesktopLogEntries failed on legacy plaintext dir: %v", err)
		}
		if elapsed := time.Since(started); elapsed >= 2*time.Second {
			t.Fatalf("persistDesktopLogEntries took %v (possible lock self-conflict)", elapsed)
		}
		assertAllLegacyLedgersMigratedAndPreserved(t, dirs2, member2)

		// 3. quotaWithTimeoutErr holding quota.lock and calling guard() on legacy plaintext dir.
		resetMasterKeyCache()
		dirs3 := testPaths(t)
		stubIdentity(t, account)
		member3 := newAccountMember(now, "tok-legacy-quota-guard")
		// Expire cached quota so quotaWithTimeoutErr takes the write path (acquires quota.lock -> guard()).
		seedFullLegacyPlaintextDir(t, dirs3, member3, now.Add(-2*time.Hour))
		origUsageSource := usageSource
		t.Cleanup(func() { usageSource = origUsageSource })
		usageSource = func(context.Context, paths) []byte {
			return []byte(`{"models":[]}`)
		}
		started = time.Now()
		if _, err := dirs3.quotaWithTimeoutErr(context.Background(), member3, account, 3*time.Second); err != nil {
			t.Fatalf("quotaWithTimeoutErr failed on legacy plaintext dir: %v", err)
		}
		if elapsed := time.Since(started); elapsed >= 2*time.Second {
			t.Fatalf("quotaWithTimeoutErr took %v (possible lock self-conflict)", elapsed)
		}
		assertAllLegacyLedgersMigratedAndPreserved(t, dirs3, member3)
	})
}

func TestLinuxDesktopGuardPreLockRespectsDesktopEvidenceLock(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	newAccountMember := func(now time.Time, seed string) membership {
		return membership{
			Server: "https://example.invalid",
			Scope:  scope{CLI: true, Desktop: true},
			redemption: redemption{
				Permit: testPermit(now),
				Upload: digest(seed),
			},
		}
	}

	updatePlaintextAnchorProof := func(t *testing.T, dirs paths, respID string, now time.Time) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dirs.data, anchorFile))
		if err != nil {
			t.Fatalf("read plaintext anchors.json: %v", err)
		}
		if hasEnvelopeMagic(raw) {
			t.Fatal("anchors.json was encrypted while desktop-evidence.lock was held exclusively")
		}
		var book anchorBook
		if err := json.Unmarshal(raw, &book); err != nil {
			t.Fatalf("unmarshal plaintext anchors.json: %v", err)
		}
		if book.Proofs == nil {
			book.Proofs = map[string]desktopProof{}
		}
		book.Proofs[digest(respID)] = desktopProof{
			At:    now.UnixNano(),
			Until: now.Add(time.Minute).UnixNano(),
		}
		if err := writeJSON(filepath.Join(dirs.data, anchorFile), book); err != nil {
			t.Fatalf("write updated plaintext anchors.json: %v", err)
		}
	}

	t.Run("recordDesktopAtGuarded waits for desktop-evidence.lock before migrating anchors.json", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := newAccountMember(now, "tok-prelock-record")
		seedFullLegacyPlaintextDir(t, dirs, member, now)
		root := filepath.Join(dirs.roaming, "Antigravity")
		writeDesktopProfile(t, dirs, account)
		writeDesktopLog(t, dirs, "boot\n")

		unlockDesktop, err := dirs.lockExclusive(context.Background(), desktopEvidenceLockFile, stateLockTimeout)
		if err != nil {
			t.Fatalf("lockExclusive(desktop-evidence.lock): %v", err)
		}

		var mu sync.Mutex
		var heldStates []bool
		preLockEntered := make(chan struct{}, 1)
		guard := func(d paths) error {
			held := d.hasHeldLock(desktopEvidenceLockFile)
			mu.Lock()
			heldStates = append(heldStates, held)
			mu.Unlock()
			if !held {
				select {
				case preLockEntered <- struct{}{}:
				default:
				}
			}
			return d.guard(member, account, now)
		}

		done := make(chan error, 1)
		started := time.Now()
		go func() {
			done <- dirs.recordDesktopAtGuarded(context.Background(), root, guard, account, "conv-prelock-race", 1, 0, "PreInvocation", now)
		}()

		select {
		case <-preLockEntered:
		case <-time.After(2 * time.Second):
			unlockDesktop()
			t.Fatal("timed out waiting for pre-lock guard invocation")
		}

		// Give the goroutine time to reach tryLockSecondaryMigrationFiles while we still hold desktop-evidence.lock.
		time.Sleep(120 * time.Millisecond)
		select {
		case err := <-done:
			unlockDesktop()
			t.Fatalf("recordDesktopAtGuarded finished while desktop-evidence.lock was still held: err=%v", err)
		default:
		}

		const concurrentResp = "resp-concurrent-anchor-record"
		updatePlaintextAnchorProof(t, dirs, concurrentResp, now)
		unlockDesktop()

		if err := <-done; err != nil {
			t.Fatalf("recordDesktopAtGuarded failed after lock release: %v", err)
		}
		if elapsed := time.Since(started); elapsed >= 3*time.Second {
			t.Fatalf("recordDesktopAtGuarded took %v (possible lock self-conflict)", elapsed)
		}

		mu.Lock()
		gotStates := append([]bool(nil), heldStates...)
		mu.Unlock()
		if len(gotStates) < 2 || gotStates[0] || !gotStates[len(gotStates)-1] {
			t.Fatalf("unexpected desktop-evidence held lock states across guard calls: %v (want [false, ..., true])", gotStates)
		}

		assertAllLegacyLedgersMigratedAndPreserved(t, dirs, member)
		anchors := dirs.loadAnchors()
		if _, ok := anchors.Proofs[digest(concurrentResp)]; !ok {
			t.Fatalf("concurrent anchor proof %q was overwritten during migration: %+v", concurrentResp, anchors.Proofs)
		}
		if len(anchors.Pending) == 0 {
			t.Fatalf("expected PreInvocation pending entry to be recorded: %+v", anchors)
		}
	})

	t.Run("persistDesktopLogEntries waits for desktop-evidence.lock before migrating anchors.json", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := newAccountMember(now, "tok-prelock-persist")
		seedFullLegacyPlaintextDir(t, dirs, member, now)
		root := filepath.Join(dirs.roaming, "Antigravity")
		writeDesktopProfile(t, dirs, account)

		unlockDesktop, err := dirs.lockExclusive(context.Background(), desktopEvidenceLockFile, stateLockTimeout)
		if err != nil {
			t.Fatalf("lockExclusive(desktop-evidence.lock): %v", err)
		}

		var mu sync.Mutex
		var heldStates []bool
		preLockEntered := make(chan struct{}, 1)
		guard := func(d paths) error {
			held := d.hasHeldLock(desktopEvidenceLockFile)
			mu.Lock()
			heldStates = append(heldStates, held)
			mu.Unlock()
			if !held {
				select {
				case preLockEntered <- struct{}{}:
				default:
				}
			}
			return d.guard(member, account, now)
		}

		done := make(chan error, 1)
		started := time.Now()
		go func() {
			done <- dirs.persistDesktopLogEntries(context.Background(), root, guard, account, anchorBinding(account), map[string]time.Time{"resp-persist-log-new": now}, now)
		}()

		select {
		case <-preLockEntered:
		case <-time.After(2 * time.Second):
			unlockDesktop()
			t.Fatal("timed out waiting for pre-lock guard invocation")
		}

		time.Sleep(120 * time.Millisecond)
		select {
		case err := <-done:
			unlockDesktop()
			t.Fatalf("persistDesktopLogEntries finished while desktop-evidence.lock was still held: err=%v", err)
		default:
		}

		const concurrentResp = "resp-concurrent-anchor-log"
		updatePlaintextAnchorProof(t, dirs, concurrentResp, now)
		unlockDesktop()

		if err := <-done; err != nil {
			t.Fatalf("persistDesktopLogEntries failed after lock release: %v", err)
		}
		if elapsed := time.Since(started); elapsed >= 3*time.Second {
			t.Fatalf("persistDesktopLogEntries took %v (possible lock self-conflict)", elapsed)
		}

		mu.Lock()
		gotStates := append([]bool(nil), heldStates...)
		mu.Unlock()
		if len(gotStates) < 2 || gotStates[0] || !gotStates[len(gotStates)-1] {
			t.Fatalf("unexpected desktop-evidence held lock states across guard calls: %v (want [false, ..., true])", gotStates)
		}

		assertAllLegacyLedgersMigratedAndPreserved(t, dirs, member)
		anchors := dirs.loadAnchors()
		if _, ok := anchors.Proofs[digest(concurrentResp)]; !ok {
			t.Fatalf("concurrent anchor proof %q was overwritten during migration: %+v", concurrentResp, anchors.Proofs)
		}
		if _, ok := anchors.Proofs[digest("resp-persist-log-new")]; !ok {
			t.Fatalf("new desktop log proof was not persisted: %+v", anchors.Proofs)
		}
	})
}

func TestLinuxPersonalCacheLockingAndSharedLockMigration(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")
	t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	t.Run("scanPersonalReadOnly never writes under shared lock and migrates after exclusive upgrade", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		viewMember := membership{
			Server: "https://example.invalid",
			Scope:  scope{},
			redemption: redemption{
				Permit: testPermit(now),
				Upload: digest("tok-shared-view-migrate"),
			},
		}
		seedFullLegacyPlaintextDir(t, dirs, viewMember, now)

		reset := now.Add(24 * time.Hour)
		start := reset.Add(-time.Duration(week) * time.Millisecond)
		binding := viewMember.localBinding(account)
		legacyView := personalCache{
			Schema:  personalViewSchema,
			At:      now.UnixMilli(),
			Binding: binding,
			Samples: []personalSample{
				{
					personalWindow: personalWindow{
						Pool:  "Gemini",
						Start: start.UnixMilli(),
						Reset: reset.UnixMilli(),
						Buckets: []personalBucket{
							{At: now.Add(-10 * time.Minute).UnixMilli(), Model: "gemini-4-neon", Requests: 2, Input: 200, Output: 20, USD: 0.01},
						},
					},
				},
			},
		}
		if err := writeJSON(filepath.Join(dirs.data, personalViewFile), legacyView); err != nil {
			t.Fatalf("write legacy personal-view.dat: %v", err)
		}

		used := 10.0
		report := &familyReport{
			Group:         "Ultra",
			Now:           now.UnixMilli(),
			UploadAllowed: true,
			Pools:         []memberPool{{Name: "Gemini", Start: start.UnixMilli(), Reset: reset.UnixMilli(), Read: now.UnixMilli(), Used: &used}},
			Members:       []memberRow{{Name: "Owner", You: true, ViewOnly: true}},
		}

		// Hold personal-view.lock in shared mode.
		unlockShared, err := dirs.lockShared(context.Background(), personalViewLockFile, stateLockTimeout)
		if err != nil {
			t.Fatalf("lockShared(personal-view.lock): %v", err)
		}

		// 1. With a short context deadline, exclusive upgrade times out, yet scanPersonalReadOnly
		// still returns the decoded read-only view without performing any disk writes.
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		gotShort := dirs.scanPersonalReadOnly(shortCtx, viewMember, account, report, nil, now.UnixMilli())
		shortCancel()
		if len(gotShort) != 1 || len(gotShort[0].Buckets) != 1 || gotShort[0].Buckets[0].Requests != 2 {
			unlockShared()
			t.Fatalf("expected cached personalWindow while exclusive lock timed out, got %+v", gotShort)
		}
		rawView, err := os.ReadFile(filepath.Join(dirs.data, personalViewFile))
		if err != nil {
			unlockShared()
			t.Fatalf("read personal-view.dat: %v", err)
		}
		if hasEnvelopeMagic(rawView) {
			unlockShared()
			t.Fatal("personal-view.dat was encrypted while a shared personal-view.lock was still held")
		}
		if _, err := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(err, os.ErrNotExist) {
			unlockShared()
			t.Fatalf("storage-seal.json was created while a shared personal-view.lock was still held: %v", err)
		}

		// 2. With normal context, scanPersonalReadOnly must wait to upgrade to exclusive lock
		// until our shared lock is released, then atomically migrate and seal the directory.
		resCh := make(chan []personalWindow, 1)
		go func() {
			resCh <- dirs.scanPersonalReadOnly(context.Background(), viewMember, account, report, nil, now.UnixMilli())
		}()

		time.Sleep(120 * time.Millisecond)
		rawViewDuring, err := os.ReadFile(filepath.Join(dirs.data, personalViewFile))
		if err != nil {
			unlockShared()
			t.Fatalf("read personal-view.dat during shared lock: %v", err)
		}
		if hasEnvelopeMagic(rawViewDuring) {
			unlockShared()
			t.Fatal("scanPersonalReadOnly encrypted personal-view.dat before shared lock was released")
		}
		if _, err := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(err, os.ErrNotExist) {
			unlockShared()
			t.Fatalf("storage-seal.json appeared before shared lock was released: %v", err)
		}

		// Release shared lock so exclusive upgrade can proceed.
		unlockShared()

		got := <-resCh
		if len(got) != 1 || len(got[0].Buckets) != 1 || got[0].Buckets[0].Requests != 2 {
			t.Fatalf("unexpected scanPersonalReadOnly result after upgrade: %+v", got)
		}
		rawViewAfter, err := os.ReadFile(filepath.Join(dirs.data, personalViewFile))
		if err != nil || !hasEnvelopeMagic(rawViewAfter) {
			t.Fatalf("expected personal-view.dat to be AEAD-encrypted after exclusive upgrade: err=%v magic=%v", err, hasEnvelopeMagic(rawViewAfter))
		}
		if !dirs.hasValidStorageSeal() {
			t.Fatal("expected storage-seal.json to be written after exclusive upgrade migration")
		}
	})

	t.Run("syncRun savePersonalSlotLocked coordinates with concurrent legacy migration and personal readers", func(t *testing.T) {
		resetMasterKeyCache()
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		memberA := membership{
			Server: "https://example.invalid",
			Scope:  scope{CLI: true},
			redemption: redemption{
				Permit: testPermit(now),
				Upload: digest("tok-personal-race-a"),
			},
		}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatalf("mkdir data dir: %v", err)
		}
		if err := writeJSON(filepath.Join(dirs.data, authorizationFile), memberA); err != nil {
			t.Fatalf("write legacy authorization.json: %v", err)
		}

		const otherAccount = "bob@example.invalid"
		slotB := loginSlotKey(otherAccount)
		bindingA := memberA.localBinding(account)
		bindingB := digest("binding-bob-personal-race")

		cacheA := personalCache{
			At:      now.UnixMilli(),
			Binding: bindingA,
		}
		if err := writeJSON(filepath.Join(dirs.data, personalFile), cacheA); err != nil {
			t.Fatalf("write legacy personal.dat: %v", err)
		}
		cacheB := personalCache{
			At:      now.UnixMilli(),
			Binding: bindingB,
		}

		reset := now.Add(24 * time.Hour)
		used := 5.0
		reportA := &familyReport{
			Group:         "Ultra",
			Now:           now.UnixMilli(),
			UploadAllowed: true,
			Pools:         []memberPool{{Name: "Gemini", Start: reset.UnixMilli() - week, Reset: reset.UnixMilli(), Read: now.UnixMilli(), Used: &used}},
			Members:       []memberRow{{Name: "Alice", You: true}},
		}

		// First verify that while personal-view.lock is held exclusively, scanPersonalReadOnly
		// with a short deadline cannot bypass the lock to trigger plaintext migration writes.
		unlockView, err := dirs.lockExclusive(context.Background(), personalViewLockFile, stateLockTimeout)
		if err != nil {
			t.Fatalf("lockExclusive(personal-view.lock): %v", err)
		}
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		_ = dirs.scanPersonalReadOnly(shortCtx, memberA, account, reportA, nil, now.UnixMilli())
		shortCancel()
		rawPersonalWhileLocked, err := os.ReadFile(filepath.Join(dirs.data, personalFile))
		if err != nil {
			unlockView()
			t.Fatalf("read personal.dat while locked: %v", err)
		}
		if hasEnvelopeMagic(rawPersonalWhileLocked) {
			unlockView()
			t.Fatal("scanPersonalReadOnly migrated personal.dat without holding personal-view.lock")
		}
		unlockView()

		var wg sync.WaitGroup
		errCh := make(chan error, 4)

		// Goroutine 1: syncRun-style writer holding sync.lock -> acquiring personal-view.lock.
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlockSync, err := dirs.lock()
			if err != nil {
				errCh <- err
				return
			}
			defer unlockSync()
			errCh <- dirs.withHeldLock(syncLockFile).savePersonalSlotLocked(context.Background(), personalFile, slotB, cacheB)
		}()

		// Goroutine 2: concurrent legacy migration via loadMemberships (acquires personal-view.lock
		// via tryLockSecondaryMigrationFiles to encrypt personal.dat).
		wg.Add(1)
		go func() {
			defer wg.Done()
			var m membership
			if err := dirs.load(authorizationFile, &m); err != nil && !errors.Is(err, invalidStorage) {
				errCh <- err
			}
		}()

		// Goroutine 3 & 4: concurrent personal() and scanPersonalReadOnly() calls.
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = dirs.personal(memberA, account, reportA, now.UnixMilli(), 300)
		}()
		go func() {
			defer wg.Done()
			_ = dirs.scanPersonalReadOnly(context.Background(), memberA, account, reportA, nil, now.UnixMilli())
		}()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("concurrent personal.dat operation failed: %v", err)
			}
		}

		if !dirs.hasValidStorageSeal() {
			t.Fatal("expected legacy directory to be sealed after concurrent personal.dat operations")
		}
		gotB, _, err := dirs.loadPersonalSlotSafe(context.Background(), personalFile, slotB, bindingB)
		if err != nil || gotB.Binding != bindingB {
			t.Fatalf("slotB lost during concurrent save/migration: got=%+v err=%v", gotB, err)
		}
		store, legacy, err := dirs.loadPersonalStore(personalFile)
		if err != nil {
			t.Fatalf("loadPersonalStore(personal.dat): %v", err)
		}
		foundA := legacy != nil && legacy.Binding == bindingA
		if !foundA {
			for _, v := range store.Slots {
				if v.Binding == bindingA {
					foundA = true
					break
				}
			}
		}
		if !foundA {
			t.Fatalf("legacy slotA entry was lost during concurrent save/migration: store=%+v legacy=%+v", store, legacy)
		}
	})
}

func TestLinuxKeyStoreMachineMissingSaltFailClosed(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")

	modes := []struct {
		name string
		env  string
	}{
		{name: "auto", env: ""},
		{name: "explicit_machine", env: linuxKeystoreMachine},
	}

	for _, mode := range modes {
		mode := mode
		t.Run("missing_salt_with_encrypted_files_"+mode.name, func(t *testing.T) {
			t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
			resetMasterKeyCache()

			dirs := paths{data: t.TempDir()}
			want := sampleMembership("tok-machine-missing-salt-" + mode.name)
			if err := dirs.save(authorizationFile, want); err != nil {
				t.Fatalf("initial machine save failed: %v", err)
			}
			assertKeystoreBackendFile(t, dirs.data, linuxKeystoreMachine)

			saltPath := filepath.Join(dirs.data, linuxMachineSaltFile)
			origSalt, err := os.ReadFile(saltPath)
			if err != nil {
				t.Fatalf("read %s: %v", linuxMachineSaltFile, err)
			}
			authPath := filepath.Join(dirs.data, authorizationFile)
			origCiphertext, err := os.ReadFile(authPath)
			if err != nil {
				t.Fatalf("read %s: %v", authorizationFile, err)
			}
			if !hasEnvelopeMagic(origCiphertext) {
				t.Fatalf("expected %s to be AEAD encrypted", authorizationFile)
			}

			// Simulate deleted or unsynced .master.salt while encrypted state remains.
			if err := os.Remove(saltPath); err != nil {
				t.Fatalf("remove %s: %v", linuxMachineSaltFile, err)
			}

			t.Setenv(linuxKeystoreEnv, mode.env)
			resetMasterKeyCache()

			var got membership
			loadErr := dirs.load(authorizationFile, &got)
			if !errors.Is(loadErr, invalidStorage) {
				t.Fatalf("load with missing salt expected invalidStorage, got %v", loadErr)
			}
			for _, wantSubstr := range []string{linuxMachineSaltFile, "agy-usage stop --consent"} {
				if !strings.Contains(loadErr.Error(), wantSubstr) {
					t.Fatalf("load error %q missing %q", loadErr.Error(), wantSubstr)
				}
			}

			saveErr := dirs.save(stateFile, stateData{LastState: "sent"})
			if !errors.Is(saveErr, invalidStorage) {
				t.Fatalf("save with missing salt expected invalidStorage, got %v", saveErr)
			}
			for _, wantSubstr := range []string{linuxMachineSaltFile, "agy-usage stop --consent"} {
				if !strings.Contains(saveErr.Error(), wantSubstr) {
					t.Fatalf("save error %q missing %q", saveErr.Error(), wantSubstr)
				}
			}

			// Direct createKey must also refuse to mint a new salt while ciphertext exists.
			if _, createErr := (linuxKeyStore{}).createKey(dirs.data); !errors.Is(createErr, invalidStorage) {
				t.Fatalf("createKey with missing salt expected invalidStorage, got %v", createErr)
			} else if !strings.Contains(createErr.Error(), linuxMachineSaltFile) {
				t.Fatalf("createKey error %q missing %q", createErr.Error(), linuxMachineSaltFile)
			}

			if _, statErr := os.Stat(saltPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("must not recreate %s when failing closed, statErr=%v", linuxMachineSaltFile, statErr)
			}
			if _, statErr := os.Stat(filepath.Join(dirs.data, stateFile)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("must not write %s when failing closed, statErr=%v", stateFile, statErr)
			}
			afterCiphertext, err := os.ReadFile(authPath)
			if err != nil || !bytes.Equal(afterCiphertext, origCiphertext) {
				t.Fatalf("existing ciphertext was modified after fail-closed error: err=%v", err)
			}

			// Restoring original .master.salt recovers cleanly.
			if err := os.WriteFile(saltPath, origSalt, 0600); err != nil {
				t.Fatalf("restore %s: %v", linuxMachineSaltFile, err)
			}
			resetMasterKeyCache()
			var recovered membership
			if err := dirs.load(authorizationFile, &recovered); err != nil || recovered != want {
				t.Fatalf("load after restoring %s failed: %+v, err=%v", linuxMachineSaltFile, recovered, err)
			}
		})

		t.Run("secret_service_ciphertext_with_backend_rewritten_to_machine_"+mode.name, func(t *testing.T) {
			setupMockSecretTool(t)
			t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
			resetMasterKeyCache()

			dirs := paths{data: t.TempDir()}
			want := sampleMembership("tok-ss-rewritten-to-machine-" + mode.name)
			if err := dirs.save(authorizationFile, want); err != nil {
				t.Fatalf("initial secret-service save failed: %v", err)
			}
			assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)

			authPath := filepath.Join(dirs.data, authorizationFile)
			origCiphertext, err := os.ReadFile(authPath)
			if err != nil {
				t.Fatalf("read %s: %v", authorizationFile, err)
			}

			// Externally rewrite .keystore-backend to machine (no .master.salt present).
			if err := os.WriteFile(filepath.Join(dirs.data, linuxKeystoreBackendFile), []byte(linuxKeystoreMachine+"\n"), 0600); err != nil {
				t.Fatalf("rewrite %s: %v", linuxKeystoreBackendFile, err)
			}

			t.Setenv(linuxKeystoreEnv, mode.env)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
			resetMasterKeyCache()

			var got membership
			if err := dirs.load(authorizationFile, &got); !errors.Is(err, invalidStorage) {
				t.Fatalf("load expected invalidStorage after backend rewrite to machine, got %v", err)
			}
			if err := dirs.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) {
				t.Fatalf("save expected invalidStorage after backend rewrite to machine, got %v", err)
			}
			if _, err := (linuxKeyStore{}).createKey(dirs.data); !errors.Is(err, invalidStorage) {
				t.Fatalf("createKey expected invalidStorage after backend rewrite to machine, got %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("must not create %s when secret-service ciphertext exists, statErr=%v", linuxMachineSaltFile, statErr)
			}
			if _, statErr := os.Stat(filepath.Join(dirs.data, stateFile)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("must not write %s when failing closed, statErr=%v", stateFile, statErr)
			}
			afterCiphertext, err := os.ReadFile(authPath)
			if err != nil || !bytes.Equal(afterCiphertext, origCiphertext) {
				t.Fatalf("secret-service ciphertext was modified: err=%v", err)
			}
		})

		t.Run("machine_bound_empty_or_plaintext_dir_allows_salt_creation_"+mode.name, func(t *testing.T) {
			t.Setenv(linuxKeystoreEnv, mode.env)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

			// 1. Empty directory bound to machine with missing .master.salt initializes cleanly.
			resetMasterKeyCache()
			emptyDirs := paths{data: t.TempDir()}
			if err := os.WriteFile(filepath.Join(emptyDirs.data, linuxKeystoreBackendFile), []byte(linuxKeystoreMachine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wantEmpty := sampleMembership("tok-machine-empty-" + mode.name)
			if err := emptyDirs.save(authorizationFile, wantEmpty); err != nil {
				t.Fatalf("save on machine-bound empty dir failed: %v", err)
			}
			if info, err := os.Stat(filepath.Join(emptyDirs.data, linuxMachineSaltFile)); err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("expected 0600 %s on empty dir init, err=%v", linuxMachineSaltFile, err)
			}
			resetMasterKeyCache()
			var gotEmpty membership
			if err := emptyDirs.load(authorizationFile, &gotEmpty); err != nil || gotEmpty != wantEmpty {
				t.Fatalf("reload on machine-bound empty dir failed: %+v, err=%v", gotEmpty, err)
			}

			// 2. Legacy plaintext-only directory bound to machine with missing .master.salt migrates cleanly.
			resetMasterKeyCache()
			plainDirs := paths{data: t.TempDir()}
			if err := os.WriteFile(filepath.Join(plainDirs.data, linuxKeystoreBackendFile), []byte(linuxKeystoreMachine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wantPlain := sampleMembership("tok-machine-plain-" + mode.name)
			plainJSON, err := json.Marshal(wantPlain)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(plainDirs.data, authorizationFile), plainJSON, 0600); err != nil {
				t.Fatal(err)
			}
			var gotPlain membership
			if err := plainDirs.load(authorizationFile, &gotPlain); err != nil || gotPlain != wantPlain {
				t.Fatalf("legacy plaintext load on machine-bound dir failed: %+v, err=%v", gotPlain, err)
			}
			onDisk, err := os.ReadFile(filepath.Join(plainDirs.data, authorizationFile))
			if err != nil || !hasEnvelopeMagic(onDisk) {
				t.Fatalf("expected legacy plaintext to be encrypted after migration, err=%v", err)
			}
			if info, err := os.Stat(filepath.Join(plainDirs.data, linuxMachineSaltFile)); err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("expected 0600 %s after legacy plaintext migration, err=%v", linuxMachineSaltFile, err)
			}
		})

		t.Run("symlink_state_file_error_propagates_fail_closed_"+mode.name, func(t *testing.T) {
			t.Setenv(linuxKeystoreEnv, mode.env)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
			resetMasterKeyCache()

			dirs := paths{data: t.TempDir()}
			if err := os.WriteFile(filepath.Join(dirs.data, linuxKeystoreBackendFile), []byte(linuxKeystoreMachine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			decoy := filepath.Join(t.TempDir(), "decoy-state.dat")
			if err := os.WriteFile(decoy, []byte(`{"last_state":"sent"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(decoy, filepath.Join(dirs.data, stateFile)); err != nil {
				t.Fatal(err)
			}

			if _, err := (linuxKeyStore{}).loadKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("loadKey expected symlink invalidStorage, got %v", err)
			}
			if _, err := (linuxKeyStore{}).createKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("createKey expected symlink invalidStorage, got %v", err)
			}
			if err := dirs.save(authorizationFile, sampleMembership("tok-symlink-fail")); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("save expected symlink invalidStorage, got %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("must not create %s when symlink check fails, statErr=%v", linuxMachineSaltFile, statErr)
			}
		})
	}
}

func TestLinuxKeyStoreSecretServiceMissingKeyFailClosed(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()
	setupMockMachineID(t, "0123456789abcdef0123456789abcdef")

	fixtures := []struct {
		name      string
		setupDisk func(t *testing.T, dirs paths) (targetFile string, origBytes []byte)
	}{
		{
			name: "protected_file_ciphertext",
			setupDisk: func(t *testing.T, dirs paths) (string, []byte) {
				t.Helper()
				_ = os.Remove(filepath.Join(dirs.data, storageSealFile))
				p := filepath.Join(dirs.data, authorizationFile)
				raw, err := os.ReadFile(p)
				if err != nil || !hasEnvelopeMagic(raw) {
					t.Fatalf("expected encrypted %s: err=%v", authorizationFile, err)
				}
				return p, raw
			},
		},
		{
			name: "storage_seal_only",
			setupDisk: func(t *testing.T, dirs paths) (string, []byte) {
				t.Helper()
				if err := dirs.writeStorageSeal(); err != nil {
					t.Fatalf("writeStorageSeal: %v", err)
				}
				for _, name := range protectedStorageFiles {
					_ = os.Remove(filepath.Join(dirs.data, name))
				}
				p := filepath.Join(dirs.data, storageSealFile)
				raw, err := os.ReadFile(p)
				if err != nil || !hasEnvelopeMagic(raw) {
					t.Fatalf("expected encrypted %s: err=%v", storageSealFile, err)
				}
				return p, raw
			},
		},
	}

	modes := []struct {
		name          string
		env           string
		removeBackend bool
	}{
		{name: "explicit_secret_service_bound", env: linuxKeystoreSecretSvc, removeBackend: false},
		{name: "explicit_secret_service_unbound", env: linuxKeystoreSecretSvc, removeBackend: true},
		{name: "auto_bound_secret_service", env: "", removeBackend: false},
		{name: "auto_unbound", env: "", removeBackend: true},
	}

	for _, fx := range fixtures {
		for _, mode := range modes {
			fx := fx
			mode := mode
			t.Run(fx.name+"/"+mode.name, func(t *testing.T) {
				stored, storeCalls, _, _ := setupMockSecretTool(t)
				t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
				t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
				resetMasterKeyCache()

				dirs := paths{data: t.TempDir()}
				want := sampleMembership("tok-ss-missing-" + fx.name + "-" + mode.name)
				if err := dirs.save(authorizationFile, want); err != nil {
					t.Fatalf("initial secret-service save failed: %v", err)
				}
				assertKeystoreBackendFile(t, dirs.data, linuxKeystoreSecretSvc)

				targetPath, origBytes := fx.setupDisk(t, dirs)
				if mode.removeBackend {
					if err := os.Remove(filepath.Join(dirs.data, linuxKeystoreBackendFile)); err != nil {
						t.Fatalf("remove %s: %v", linuxKeystoreBackendFile, err)
					}
				}

				// Simulate lost Secret Service master key (keyring wiped/reset).
				clear(stored)
				storesBefore := storeCalls.Load()
				t.Setenv(linuxKeystoreEnv, mode.env)
				resetMasterKeyCache()

				assertMissingSecretServiceErr := func(op string, err error) {
					t.Helper()
					if !errors.Is(err, invalidStorage) {
						t.Fatalf("%s expected invalidStorage, got %v", op, err)
					}
					for _, substr := range []string{"Secret Service", "agy-usage stop --consent"} {
						if !strings.Contains(err.Error(), substr) {
							t.Fatalf("%s error %q missing %q", op, err.Error(), substr)
						}
					}
				}

				_, loadKeyErr := (linuxKeyStore{}).loadKey(dirs.data)
				assertMissingSecretServiceErr("loadKey", loadKeyErr)

				_, createKeyErr := (linuxKeyStore{}).createKey(dirs.data)
				assertMissingSecretServiceErr("createKey", createKeyErr)

				saveErr := dirs.save(stateFile, stateData{LastState: "sent"})
				assertMissingSecretServiceErr("dirs.save", saveErr)

				if storeCalls.Load() != storesBefore {
					t.Fatalf("must not call secret-tool store when key is missing with existing ciphertext: got %d new calls", storeCalls.Load()-storesBefore)
				}
				if _, statErr := os.Stat(filepath.Join(dirs.data, stateFile)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("must not write %s when failing closed, statErr=%v", stateFile, statErr)
				}
				if _, statErr := os.Stat(filepath.Join(dirs.data, linuxMachineSaltFile)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("must not create %s when failing closed, statErr=%v", linuxMachineSaltFile, statErr)
				}
				if mode.removeBackend {
					if _, statErr := os.Stat(filepath.Join(dirs.data, linuxKeystoreBackendFile)); !errors.Is(statErr, os.ErrNotExist) {
						t.Fatalf("must not write %s when unbound dir fails closed, statErr=%v", linuxKeystoreBackendFile, statErr)
					}
				}
				afterBytes, err := os.ReadFile(targetPath)
				if err != nil || !bytes.Equal(afterBytes, origBytes) {
					t.Fatalf("existing ciphertext %s was modified: err=%v", targetPath, err)
				}
			})
		}
	}

	t.Run("machine_mode_storage_seal_only_missing_salt_fails_closed", func(t *testing.T) {
		t.Setenv(linuxKeystoreEnv, linuxKeystoreMachine)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
		resetMasterKeyCache()

		dirs := paths{data: t.TempDir()}
		if err := dirs.save(authorizationFile, sampleMembership("tok-machine-seal-only")); err != nil {
			t.Fatalf("initial machine save failed: %v", err)
		}
		if err := dirs.writeStorageSeal(); err != nil {
			t.Fatalf("writeStorageSeal: %v", err)
		}
		for _, name := range protectedStorageFiles {
			_ = os.Remove(filepath.Join(dirs.data, name))
		}
		saltPath := filepath.Join(dirs.data, linuxMachineSaltFile)
		if err := os.Remove(saltPath); err != nil {
			t.Fatalf("remove %s: %v", linuxMachineSaltFile, err)
		}
		resetMasterKeyCache()

		if _, err := (linuxKeyStore{}).loadKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), linuxMachineSaltFile) {
			t.Fatalf("loadKey expected missing salt invalidStorage, got %v", err)
		}
		if _, err := (linuxKeyStore{}).createKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), linuxMachineSaltFile) {
			t.Fatalf("createKey expected missing salt invalidStorage, got %v", err)
		}
		if err := dirs.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), linuxMachineSaltFile) {
			t.Fatalf("dirs.save expected missing salt invalidStorage, got %v", err)
		}
		if _, statErr := os.Stat(saltPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("must not recreate %s when %s exists, statErr=%v", linuxMachineSaltFile, storageSealFile, statErr)
		}
	})

	t.Run("symlink_storage_seal_rejected_fail_closed", func(t *testing.T) {
		_, storeCalls, _, _ := setupMockSecretTool(t)
		t.Setenv(linuxKeystoreEnv, linuxKeystoreSecretSvc)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
		resetMasterKeyCache()

		dirs := paths{data: t.TempDir()}
		decoy := filepath.Join(t.TempDir(), "decoy-seal.dat")
		if err := os.WriteFile(decoy, []byte(`{"v":1,"sealed":true}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(decoy, filepath.Join(dirs.data, storageSealFile)); err != nil {
			t.Fatal(err)
		}

		if _, err := (linuxKeyStore{}).loadKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("loadKey expected symlink invalidStorage, got %v", err)
		}
		if _, err := (linuxKeyStore{}).createKey(dirs.data); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("createKey expected symlink invalidStorage, got %v", err)
		}
		if err := dirs.save(authorizationFile, sampleMembership("tok-sym-seal")); !errors.Is(err, invalidStorage) || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("dirs.save expected symlink invalidStorage, got %v", err)
		}
		if storeCalls.Load() != 0 {
			t.Fatalf("must not call secret-tool store when %s is a symlink, got %d", storageSealFile, storeCalls.Load())
		}
	})

	t.Run("empty_and_legacy_plaintext_dirs_init_and_migrate_cleanly", func(t *testing.T) {
		modeCases := []struct {
			name        string
			env         string
			dbus        string
			wantBackend string
		}{
			{name: "explicit_secret_service", env: linuxKeystoreSecretSvc, dbus: "unix:path=/run/user/1000/bus", wantBackend: linuxKeystoreSecretSvc},
			{name: "explicit_machine", env: linuxKeystoreMachine, dbus: "", wantBackend: linuxKeystoreMachine},
			{name: "auto_desktop", env: "", dbus: "unix:path=/run/user/1000/bus", wantBackend: linuxKeystoreSecretSvc},
		}
		for _, mc := range modeCases {
			mc := mc
			t.Run(mc.name, func(t *testing.T) {
				setupMockSecretTool(t)
				t.Setenv(linuxKeystoreEnv, mc.env)
				t.Setenv("DBUS_SESSION_BUS_ADDRESS", mc.dbus)

				// 1. Fresh empty directory initializes and writes .keystore-backend.
				resetMasterKeyCache()
				emptyDirs := paths{data: t.TempDir()}
				wantEmpty := sampleMembership("tok-empty-" + mc.name)
				if err := emptyDirs.save(authorizationFile, wantEmpty); err != nil {
					t.Fatalf("empty dir save failed: %v", err)
				}
				assertKeystoreBackendFile(t, emptyDirs.data, mc.wantBackend)
				resetMasterKeyCache()
				var gotEmpty membership
				if err := emptyDirs.load(authorizationFile, &gotEmpty); err != nil || gotEmpty != wantEmpty {
					t.Fatalf("empty dir reload failed: %+v, err=%v", gotEmpty, err)
				}

				// 2. Legacy plaintext directory migrates and writes .keystore-backend.
				resetMasterKeyCache()
				plainDirs := paths{data: t.TempDir()}
				wantPlain := sampleMembership("tok-plain-" + mc.name)
				plainJSON, err := json.Marshal(wantPlain)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(plainDirs.data, authorizationFile), plainJSON, 0600); err != nil {
					t.Fatal(err)
				}
				var gotPlain membership
				if err := plainDirs.load(authorizationFile, &gotPlain); err != nil || gotPlain != wantPlain {
					t.Fatalf("legacy plaintext load failed: %+v, err=%v", gotPlain, err)
				}
				assertKeystoreBackendFile(t, plainDirs.data, mc.wantBackend)
				onDisk, err := os.ReadFile(filepath.Join(plainDirs.data, authorizationFile))
				if err != nil || !hasEnvelopeMagic(onDisk) {
					t.Fatalf("expected legacy plaintext migrated to AEAD envelope: err=%v", err)
				}
			})
		}
	})
}
