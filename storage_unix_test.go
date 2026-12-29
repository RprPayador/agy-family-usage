//go:build darwin || linux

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
	"syscall"
	"testing"
	"time"
)

func sampleMembership(token string) membership {
	now := time.Now().UTC()
	return membership{
		redemption: redemption{
			Permit: permit{
				Salt:  strings.Repeat("a", 64),
				Code:  "0123456789abcdef",
				From:  now.Add(-time.Hour).UnixMilli(),
				Until: now.Add(time.Hour).UnixMilli(),
			},
			Upload: token,
		},
		Server: "https://example.invalid",
		Cert:   "cert-fingerprint",
		Scope:  scope{CLI: true, Desktop: true},
	}
}

func TestStorageAEADEncryptAllStateFilesAndPermissions(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: filepath.Join(t.TempDir(), "state-dir")}
	secretToken := "secret-upload-bearer-token-9876543210"
	member := sampleMembership(secretToken)
	state := stateData{LastState: "sent", Sent: 12345, Interval: 300, Version: "0.4.20"}
	personal := personalCache{Binding: "binding-1", Schema: 2, At: 12345}
	personalView := personalCache{Binding: "binding-1", Schema: personalViewSchema, At: 12345}

	files := []struct {
		name  string
		value any
	}{
		{authorizationFile, member},
		{stateFile, state},
		{personalFile, personal},
		{personalViewFile, personalView},
	}

	for _, f := range files {
		if err := dirs.save(f.name, f.value); err != nil {
			t.Fatalf("save(%s) failed: %v", f.name, err)
		}
		path := filepath.Join(dirs.data, f.name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read(%s) failed: %v", f.name, err)
		}
		if !hasEnvelopeMagic(raw) {
			t.Fatalf("%s missing AEAD envelope magic header", f.name)
		}
		if bytes.Contains(raw, []byte(secretToken)) || bytes.Contains(raw, []byte(`"upload"`)) || bytes.Contains(raw, []byte(`"last"`)) || bytes.Contains(raw, []byte(`"Binding"`)) {
			t.Fatalf("%s contains plaintext JSON or secret token on disk", f.name)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %o, want 0600", f.name, info.Mode().Perm())
		}
	}

	dirInfo, err := os.Stat(dirs.data)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("data dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}

	// Verify round-trip load and in-process key caching (only 1 create + 1 initial load).
	var gotMember membership
	if err := dirs.load(authorizationFile, &gotMember); err != nil {
		t.Fatalf("load(membership.dat) failed: %v", err)
	}
	if gotMember != member {
		t.Fatalf("loaded membership mismatch: got %+v, want %+v", gotMember, member)
	}
	var gotState stateData
	if err := dirs.load(stateFile, &gotState); err != nil || gotState.LastState != "sent" {
		t.Fatalf("load(state.dat) failed: %+v, err=%v", gotState, err)
	}
	var gotPersonal personalCache
	if err := dirs.load(personalFile, &gotPersonal); err != nil || gotPersonal.Binding != "binding-1" {
		t.Fatalf("load(personal.dat) failed: %+v, err=%v", gotPersonal, err)
	}
	var gotPersonalView personalCache
	if err := dirs.load(personalViewFile, &gotPersonalView); err != nil || gotPersonalView.Binding != "binding-1" {
		t.Fatalf("load(personal-view.dat) failed: %+v, err=%v", gotPersonalView, err)
	}

	if store.createCalls != 1 || store.loadCalls > 2 {
		t.Fatalf("expected process-wide key cache (<=2 loads + 1 create), got loadCalls=%d createCalls=%d", store.loadCalls, store.createCalls)
	}
}

func TestStorageAEADTamperTruncationAndCrossFileSwapRejected(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: t.TempDir()}
	member := sampleMembership("tok-tamper-check")
	state := stateData{LastState: "waiting", Interval: 300}

	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(stateFile, state); err != nil {
		t.Fatal(err)
	}

	memberPath := filepath.Join(dirs.data, authorizationFile)
	statePath := filepath.Join(dirs.data, stateFile)
	origMember, err := os.ReadFile(memberPath)
	if err != nil {
		t.Fatal(err)
	}
	origState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cross-file swap: state.dat contents placed into membership.dat must fail AAD check.
	if err := os.WriteFile(memberPath, origState, 0600); err != nil {
		t.Fatal(err)
	}
	var out membership
	if err := dirs.load(authorizationFile, &out); !errors.Is(err, invalidStorage) {
		t.Fatalf("cross-file swap expected invalidStorage, got %v", err)
	}

	// 2. Flip bytes in magic, version, nonce, ciphertext, and auth tag.
	positions := []struct {
		label string
		idx   int
	}{
		{"magic", 0},
		{"version", len(envelopeMagic)},
		{"nonce", len(envelopeMagic) + 1},
		{"ciphertext", len(envelopeMagic) + 1 + envelopeNonce},
		{"tag", len(origMember) - 1},
	}
	for _, pos := range positions {
		mutated := bytes.Clone(origMember)
		mutated[pos.idx] ^= 0xff
		if err := os.WriteFile(memberPath, mutated, 0600); err != nil {
			t.Fatal(err)
		}
		var m membership
		if err := dirs.load(authorizationFile, &m); !errors.Is(err, invalidStorage) {
			t.Fatalf("tampered %s expected invalidStorage, got %v", pos.label, err)
		}
	}

	// 3. Truncated envelope must fail with invalidStorage.
	for _, truncLen := range []int{0, 4, len(envelopeMagic) + 1, len(envelopeMagic) + 1 + envelopeNonce + 4, len(origMember) - 1} {
		if err := os.WriteFile(memberPath, origMember[:truncLen], 0600); err != nil {
			t.Fatal(err)
		}
		var m membership
		if err := dirs.load(authorizationFile, &m); !errors.Is(err, invalidStorage) {
			t.Fatalf("truncated(%d) expected invalidStorage, got %v", truncLen, err)
		}
	}

	// 4. Restoring original ciphertext succeeds again.
	if err := os.WriteFile(memberPath, origMember, 0600); err != nil {
		t.Fatal(err)
	}
	var restored membership
	if err := dirs.load(authorizationFile, &restored); err != nil || restored != member {
		t.Fatalf("restored load failed: %+v, err=%v", restored, err)
	}
}

func TestStorageLegacyPlaintextMigration(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: t.TempDir()}
	secretToken := "legacy-v0417-plaintext-upload-token"
	member := sampleMembership(secretToken)
	legacyJSON, err := json.Marshal(member)
	if err != nil {
		t.Fatal(err)
	}
	memberPath := filepath.Join(dirs.data, authorizationFile)
	if err := os.WriteFile(memberPath, legacyJSON, 0600); err != nil {
		t.Fatal(err)
	}

	var loaded membership
	if err := dirs.load(authorizationFile, &loaded); err != nil {
		t.Fatalf("legacy load failed: %v", err)
	}
	if loaded != member {
		t.Fatalf("legacy loaded membership mismatch: got %+v, want %+v", loaded, member)
	}

	// File on disk must now be upgraded in-place to an AEAD envelope.
	onDisk, err := os.ReadFile(memberPath)
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnvelopeMagic(onDisk) {
		t.Fatalf("expected legacy membership.dat to be migrated to AEAD envelope")
	}
	if bytes.Contains(onDisk, []byte(secretToken)) || bytes.Contains(onDisk, []byte(`"upload"`)) {
		t.Fatalf("migrated membership.dat still contains plaintext token/JSON")
	}
	info, err := os.Stat(memberPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("migrated file mode = %o, want 0600", info.Mode().Perm())
	}

	// Subsequent load after cache reset still decrypts cleanly.
	resetMasterKeyCache()
	var reloaded membership
	if err := dirs.load(authorizationFile, &reloaded); err != nil || reloaded != member {
		t.Fatalf("reload after migration failed: %+v, err=%v", reloaded, err)
	}
}

func TestStorageStopCleansAndRotatesMasterKey(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: t.TempDir()}
	member := sampleMembership("tok-rotate-1")
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	firstKey, err := store.loadKey(dirs.data)
	if err != nil {
		t.Fatal(err)
	}

	st := dirs.stop("off")
	if st.State != "off" {
		t.Fatalf("stop state = %q, want off", st.State)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected membership.dat removed after stop, err=%v", err)
	}
	if _, err := store.loadKey(dirs.data); !errors.Is(err, errKeyNotFound) {
		t.Fatalf("expected master key deleted after stop, got err=%v", err)
	}

	// Re-saving generates a brand new rotated master key.
	if err := dirs.save(authorizationFile, sampleMembership("tok-rotate-2")); err != nil {
		t.Fatal(err)
	}
	secondKey, err := store.loadKey(dirs.data)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstKey, secondKey) {
		t.Fatalf("expected rotated master key after stop(), got identical key")
	}
}

func TestStorageDataDirHardeningAndEnvValidation(t *testing.T) {
	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	privateBase, err := os.MkdirTemp(realHome, ".agy-usage-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateBase) })
	if err := os.Chmod(privateBase, 0700); err != nil {
		t.Fatal(err)
	}

	// 1. Valid custom private directory with 0700 is accepted.
	validDir := filepath.Join(privateBase, "valid-data")
	if err := os.Mkdir(validDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", validDir)
	dirs, err := layout()
	if err != nil || dirs.data != validDir {
		t.Fatalf("valid custom dir rejected: dirs=%+v err=%v", dirs, err)
	}

	// 2. Reject relative path, root, shared dirs (/tmp, /var/tmp, /dev/shm), and cloud sync dirs.
	rejectedPaths := []string{
		"relative/path",
		"/",
		"/tmp",
		"/tmp/agy-test-dir",
		"/var/tmp/agy-test-dir",
		"/dev/shm/agy-test-dir",
		"/Users/Shared/agy-test-dir",
		filepath.Join(privateBase, "Dropbox", "agy"),
		filepath.Join(privateBase, "OneDrive - Personal", "agy"),
		filepath.Join(privateBase, "Google Drive", "agy"),
		filepath.Join(privateBase, "Library", "Mobile Documents", "com~apple~CloudDocs", "agy"),
		filepath.Join(privateBase, "Library", "CloudStorage", "GoogleDrive-user", "agy"),
	}
	for _, bad := range rejectedPaths {
		t.Setenv("AGY_FAMILY_USAGE_DATA", bad)
		if _, err := layout(); !errors.Is(err, invalidStorage) {
			t.Fatalf("expected layout() to reject AGY_FAMILY_USAGE_DATA=%q with invalidStorage, got %v", bad, err)
		}
	}

	// 3. Reject symlink target, reject symlinked ancestor into /tmp, but allow
	// legitimate system/distro/Nix-style symlinked ancestors (e.g. /home -> /var/home).
	symlinkTarget := filepath.Join(privateBase, "link-data")
	if err := os.Symlink(validDir, symlinkTarget); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", symlinkTarget)
	if _, err := layout(); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected layout() to reject symlink target, got %v", err)
	}

	// Symlinked ancestor into a private real directory (simulating Fedora Silverblue / Nix / Stow) must succeed.
	ancestorChild := filepath.Join(symlinkTarget, "child-data")
	t.Setenv("AGY_FAMILY_USAGE_DATA", ancestorChild)
	ancestorDirs, err := layout()
	if err != nil || ancestorDirs.data != ancestorChild {
		t.Fatalf("expected layout() to allow private symlinked ancestor, got dirs=%+v err=%v", ancestorDirs, err)
	}
	if err := ancestorDirs.save(stateFile, stateData{LastState: "sent"}); err != nil {
		t.Fatalf("save() under symlinked ancestor failed: %v", err)
	}
	lockH, err := ancestorDirs.lockNamed("sync.lock")
	if err != nil {
		t.Fatalf("lockNamed() under symlinked ancestor failed: %v", err)
	}
	closeLock(lockH)
	var ancestorState stateData
	if err := ancestorDirs.load(stateFile, &ancestorState); err != nil || ancestorState.LastState != "sent" {
		t.Fatalf("load() under symlinked ancestor failed: %+v err=%v", ancestorState, err)
	}

	// Symlinked ancestor pointing into /tmp must still be rejected.
	tmpLink := filepath.Join(privateBase, "link-to-tmp")
	if err := os.Symlink("/tmp", tmpLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", filepath.Join(tmpLink, "agy-child"))
	if _, err := layout(); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected layout() to reject symlinked ancestor into /tmp, got %v", err)
	}

	// Symlink state files and lock files inside dataDir must be rejected.
	symFileDir := paths{data: filepath.Join(privateBase, "sym-file-dir")}
	if err := os.Mkdir(symFileDir.data, 0700); err != nil {
		t.Fatal(err)
	}
	decoyFile := filepath.Join(privateBase, "decoy.json")
	if err := os.WriteFile(decoyFile, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyFile, filepath.Join(symFileDir.data, authorizationFile)); err != nil {
		t.Fatal(err)
	}
	var symMember membership
	if err := symFileDir.load(authorizationFile, &symMember); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected load() to reject symlink state file, got %v", err)
	}
	if err := symFileDir.save(authorizationFile, sampleMembership("tok-sym")); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected save() to reject symlink state file, got %v", err)
	}
	if err := os.Symlink(decoyFile, filepath.Join(symFileDir.data, "sync.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := symFileDir.lockNamed("sync.lock"); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected lockNamed() to reject symlink lock file, got %v", err)
	}

	// 4. Reject overly broad custom directory permissions (0755).
	broadDir := filepath.Join(privateBase, "broad-data")
	if err := os.Mkdir(broadDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(broadDir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", broadDir)
	if _, err := layout(); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected layout() to reject 0755 AGY_FAMILY_USAGE_DATA, got %v", err)
	}

	// 5. Reject directory owned by another user.
	origUID := currentUIDFunc
	currentUIDFunc = func() int { return os.Getuid() + 1000 }
	t.Cleanup(func() { currentUIDFunc = origUID })
	t.Setenv("AGY_FAMILY_USAGE_DATA", validDir)
	if _, err := layout(); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected layout() to reject non-owner AGY_FAMILY_USAGE_DATA, got %v", err)
	}
	if err := (paths{data: validDir}).save(stateFile, stateData{}); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected save() to reject non-owner dirs.data, got %v", err)
	}
	currentUIDFunc = origUID

	// 6. Existing default dirs.data with 0755 is explicitly converged to 0700 on save().
	defaultDir := filepath.Join(privateBase, "existing-default")
	if err := os.Mkdir(defaultDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(defaultDir, 0755); err != nil {
		t.Fatal(err)
	}
	defaultPaths := paths{data: defaultDir}
	if err := defaultPaths.save(stateFile, stateData{LastState: "waiting"}); err != nil {
		t.Fatalf("save() on existing default dir failed: %v", err)
	}
	info, err := os.Stat(defaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("expected existing default data dir converged to 0700, got %o", info.Mode().Perm())
	}
}

func TestStorageLoadMigratingUnixAEADAndCrossFileSwap(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: filepath.Join(t.TempDir(), "ledgers")}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}

	// Seed legacy plaintext JSON ledgers (with an extra legacy field to verify forward-compat decodeLegacyJSON).
	if err := os.WriteFile(filepath.Join(dirs.data, anchorFile), []byte(`{"login":"bind-a","legacy_extra":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirs.data, historyFile), []byte(`{"binding":"bind-h","pools":{}}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Legacy plaintext loads with migrated=true and re-encrypts to AEAD envelope.
	var anchor anchorBook
	migrated, err := dirs.loadMigrating(anchorFile, &anchor)
	if err != nil || !migrated || anchor.Login != "bind-a" {
		t.Fatalf("loadMigrating(anchors.json) = (%v, %v, %+v), want (true, nil, bind-a)", migrated, err, anchor)
	}
	if err := dirs.save(anchorFile, anchor); err != nil {
		t.Fatalf("save(anchors.json) failed: %v", err)
	}
	rawAnchor, err := os.ReadFile(filepath.Join(dirs.data, anchorFile))
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnvelopeMagic(rawAnchor) {
		t.Fatalf("migrated anchors.json missing AEAD envelope magic")
	}

	// 2. Subsequent loadMigrating on AEAD envelope returns migrated=false.
	var reloadedAnchor anchorBook
	migrated, err = dirs.loadMigrating(anchorFile, &reloadedAnchor)
	if err != nil || migrated || reloadedAnchor.Login != "bind-a" {
		t.Fatalf("reloaded loadMigrating(anchors.json) = (%v, %v, %+v), want (false, nil, bind-a)", migrated, err, reloadedAnchor)
	}

	// 3. Cross-file swap (anchors.json ciphertext placed into history.json) fails closed due to AAD filename binding.
	if err := os.WriteFile(filepath.Join(dirs.data, historyFile), rawAnchor, 0600); err != nil {
		t.Fatal(err)
	}
	var swapped bookFile
	if migrated, err := dirs.loadMigrating(historyFile, &swapped); !errors.Is(err, invalidStorage) || migrated {
		t.Fatalf("cross-file swap loadMigrating(history.json) = (%v, %v), want (false, invalidStorage)", migrated, err)
	}
}

func TestStorageUnixMasterKeyBlocksPlaintextDowngradeWithoutSealOrEncryptedFiles(t *testing.T) {
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	dirs := paths{data: filepath.Join(t.TempDir(), "sealed-unix")}
	member := sampleMembership("tok-unix-key-gate")
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatalf("save authorization: %v", err)
	}
	if err := dirs.writeStorageSeal(); err != nil {
		t.Fatalf("writeStorageSeal: %v", err)
	}

	// Attacker deletes storage-sealed.dat and replaces EVERY file on disk with
	// valid plaintext JSON, leaving only the master key in the platform keystore.
	_ = os.Remove(filepath.Join(dirs.data, storageSealFile))
	resetMasterKeyCache()

	forgedAuth, _ := json.Marshal(member)
	authPath := filepath.Join(dirs.data, authorizationFile)
	if err := os.WriteFile(authPath, forgedAuth, 0600); err != nil {
		t.Fatal(err)
	}
	forgedVC, _ := json.Marshal(verifiedCallBook{Login: verifiedCallsBinding("user@example.invalid")})
	vcPath := filepath.Join(dirs.data, verifiedCallsFile)
	if err := os.WriteFile(vcPath, forgedVC, 0600); err != nil {
		t.Fatal(err)
	}

	var gotMember membership
	if err := dirs.load(authorizationFile, &gotMember); !errors.Is(err, invalidStorage) {
		t.Fatalf("load(membership.dat) with master key in keystore = %v, want invalidStorage", err)
	}
	var gotVC verifiedCallBook
	if migrated, err := dirs.loadMigrating(verifiedCallsFile, &gotVC); !errors.Is(err, invalidStorage) || migrated {
		t.Fatalf("loadMigrating(verified-calls.json) with master key in keystore = (%v, %v), want (false, invalidStorage)", migrated, err)
	}

	// Neither file may be overwritten or re-signed.
	if raw, err := os.ReadFile(authPath); err != nil || !bytes.Equal(raw, forgedAuth) {
		t.Fatalf("membership.dat was modified after rejected plaintext load: err=%v", err)
	}
	if raw, err := os.ReadFile(vcPath); err != nil || !bytes.Equal(raw, forgedVC) {
		t.Fatalf("verified-calls.json was modified after rejected plaintext load: err=%v", err)
	}
}

type fileCleanupKeyStore struct {
	*memoryKeyStore
}

func (s *fileCleanupKeyStore) deleteKey(dataDir string) error {
	_ = os.Remove(filepath.Join(dataDir, ".keystore-backend"))
	_ = os.Remove(filepath.Join(dataDir, ".master.salt"))
	return s.memoryKeyStore.deleteKey(dataDir)
}

func TestDeleteMasterKeySerializesWithStorageKeyLock(t *testing.T) {
	t.Run("blocks while .storage-key.lock is held and cleans metadata and cache on release", func(t *testing.T) {
		base := newMemoryKeyStore()
		store := &fileCleanupKeyStore{memoryKeyStore: base}
		defer setUnixKeyStore(store)()

		dataDir := filepath.Join(t.TempDir(), "key-lock-dir")
		if err := ensureDataDir(dataDir); err != nil {
			t.Fatalf("ensureDataDir: %v", err)
		}
		key, err := getOrCreateMasterKey(dataDir)
		if err != nil {
			t.Fatalf("getOrCreateMasterKey: %v", err)
		}
		zeroBytes(key)

		backendPath := filepath.Join(dataDir, ".keystore-backend")
		saltPath := filepath.Join(dataDir, ".master.salt")
		if err := os.WriteFile(backendPath, []byte("machine\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(saltPath, []byte("0123456789abcdef0123456789abcdef"), 0600); err != nil {
			t.Fatal(err)
		}

		// Hold an exclusive flock directly on .storage-key.lock to verify cross-process serialization.
		lockPath := filepath.Join(dataDir, storageKeyLockFile)
		lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatalf("open lock file: %v", err)
		}
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
			_ = lockFile.Close()
			t.Fatalf("flock LOCK_EX: %v", err)
		}
		unlocked := false
		defer func() {
			if !unlocked {
				_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
				_ = lockFile.Close()
			}
		}()

		done := make(chan struct{})
		go func() {
			defer close(done)
			deleteMasterKey(dataDir)
		}()

		select {
		case <-done:
			t.Fatal("deleteMasterKey completed while .storage-key.lock was held")
		case <-time.After(60 * time.Millisecond):
		}

		base.mu.Lock()
		delCallsWhileLocked := base.deleteCalls
		base.mu.Unlock()
		if delCallsWhileLocked != 0 {
			t.Fatalf("store.deleteKey was called while .storage-key.lock was held: deleteCalls=%d", delCallsWhileLocked)
		}
		if _, err := os.Stat(backendPath); err != nil {
			t.Fatalf(".keystore-backend removed while lock was held: %v", err)
		}
		if _, err := os.Stat(saltPath); err != nil {
			t.Fatalf(".master.salt removed while lock was held: %v", err)
		}

		// Release .storage-key.lock and verify deleteMasterKey proceeds and cleans up everything.
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN); err != nil {
			t.Fatalf("flock LOCK_UN: %v", err)
		}
		_ = lockFile.Close()
		unlocked = true

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("deleteMasterKey did not complete after .storage-key.lock was released")
		}

		base.mu.Lock()
		delCallsAfter := base.deleteCalls
		base.mu.Unlock()
		if delCallsAfter != 1 {
			t.Fatalf("expected 1 store.deleteKey call after unlock, got %d", delCallsAfter)
		}
		if _, err := os.Stat(backendPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".keystore-backend still exists after deleteMasterKey: %v", err)
		}
		if _, err := os.Stat(saltPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".master.salt still exists after deleteMasterKey: %v", err)
		}

		cacheKey := canonicalDataDir(dataDir)
		unixKeyStoreMu.RLock()
		_, cached := masterKeyCache[cacheKey]
		unixKeyStoreMu.RUnlock()
		if cached {
			t.Fatal("masterKeyCache entry was not cleared by deleteMasterKey")
		}
		if masterKeyPresent(dataDir) {
			t.Fatal("masterKeyPresent still true after deleteMasterKey")
		}
	})

	t.Run("missing dataDir evicts cache without recreating dir or lockless delete", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		cacheKey := canonicalDataDir(missingDir)
		unixKeyStoreMu.Lock()
		masterKeyCache[cacheKey] = bytes.Repeat([]byte{0x42}, masterKeySize)
		unixKeyStoreMu.Unlock()

		deleteMasterKey(missingDir)

		unixKeyStoreMu.RLock()
		_, cached := masterKeyCache[cacheKey]
		unixKeyStoreMu.RUnlock()
		if cached {
			t.Fatal("masterKeyCache entry was not evicted for missing dataDir")
		}
		if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("deleteMasterKey unexpectedly created missing dataDir: %v", err)
		}
		if store.deleteCalls != 0 {
			t.Fatalf("expected 0 lockless store.deleteKey calls for missing dataDir, got %d", store.deleteCalls)
		}
	})

	t.Run("symlink lock file evicts cache without lockless delete", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dataDir := filepath.Join(t.TempDir(), "symlink-lock-dir")
		if err := ensureDataDir(dataDir); err != nil {
			t.Fatalf("ensureDataDir: %v", err)
		}
		decoy := filepath.Join(t.TempDir(), "decoy-lock")
		if err := os.WriteFile(decoy, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(decoy, filepath.Join(dataDir, storageKeyLockFile)); err != nil {
			t.Fatal(err)
		}

		cacheKey := canonicalDataDir(dataDir)
		unixKeyStoreMu.Lock()
		masterKeyCache[cacheKey] = bytes.Repeat([]byte{0x24}, masterKeySize)
		unixKeyStoreMu.Unlock()

		deleteMasterKey(dataDir)

		unixKeyStoreMu.RLock()
		_, cached := masterKeyCache[cacheKey]
		unixKeyStoreMu.RUnlock()
		if cached {
			t.Fatal("masterKeyCache entry was not evicted when .storage-key.lock is a symlink")
		}
		if store.deleteCalls != 0 {
			t.Fatalf("expected 0 lockless store.deleteKey calls when lock is symlink, got %d", store.deleteCalls)
		}
	})
}

func TestPersistDesktopLogEntriesGuardDoesNotRecreateMasterKeyAfterStop(t *testing.T) {
	stubAuditSources(t, nil, winINetProxyConfig{})
	store := newMemoryKeyStore()
	defer setUnixKeyStore(store)()

	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	seedDesktopAuthMember(t, dirs, now)

	root := filepath.Join(dirs.roaming, "Antigravity")
	respID := "resp-unix-no-key-resurrect-1"
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), respID))

	members, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatalf("loadMemberships: %v", err)
	}
	_, slot, ok := members.slotForLogin(account)
	if !ok {
		t.Fatal("expected membership slot before stop")
	}
	guard := func(d paths) error { return d.guard(slot.Member, account, now) }

	if st := dirs.stopWithConsent(true); st.State != "off" {
		t.Fatalf("stopWithConsent failed: %+v", st)
	}
	if masterKeyPresent(dirs.data) {
		t.Fatal("expected master key to be deleted after stopWithConsent")
	}
	createsAfterStop := store.createCalls

	verified := map[string]time.Time{
		respID: now.Add(-2 * time.Minute),
	}
	if err := dirs.persistDesktopLogEntries(context.Background(), root, guard, account, anchorBinding(account), verified, now); err == nil {
		t.Fatal("expected stale persistDesktopLogEntries to fail guard after stop")
	}
	if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("anchors.json recreated after stop: %v", err)
	}
	if store.createCalls != createsAfterStop || masterKeyPresent(dirs.data) {
		t.Fatalf("master key was recreated after stop: createCalls=%d (was %d), present=%v", store.createCalls, createsAfterStop, masterKeyPresent(dirs.data))
	}
}

type blockingLoadKeyStore struct {
	*memoryKeyStore
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (s *blockingLoadKeyStore) loadKey(dataDir string) ([]byte, error) {
	key, err := s.memoryKeyStore.loadKey(dataDir)
	if err == nil {
		s.once.Do(func() {
			close(s.entered)
			<-s.release
		})
	}
	return key, err
}

func TestMasterKeyCacheGenerationPreventsGhostKeyBackfill(t *testing.T) {
	cases := []struct {
		name string
		call func(dataDir string) ([]byte, error)
	}{
		{
			name: "getMasterKey",
			call: func(dataDir string) ([]byte, error) {
				return getMasterKey(dataDir)
			},
		},
		{
			name: "getOrCreateMasterKey",
			call: func(dataDir string) ([]byte, error) {
				return getOrCreateMasterKey(dataDir)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := newMemoryKeyStore()
			store := &blockingLoadKeyStore{
				memoryKeyStore: base,
				entered:        make(chan struct{}),
				release:        make(chan struct{}),
			}
			defer setUnixKeyStore(store)()

			dataDir := filepath.Join(t.TempDir(), "ghost-key-dir")
			if err := ensureDataDir(dataDir); err != nil {
				t.Fatalf("ensureDataDir: %v", err)
			}
			k1, err := base.createKey(dataDir)
			if err != nil {
				t.Fatalf("createKey: %v", err)
			}
			defer zeroBytes(k1)

			// Ensure cache is empty so the caller takes the lockless loadKey path.
			resetMasterKeyCache()

			loadDone := make(chan error, 1)
			go func() {
				key, loadErr := tc.call(dataDir)
				if key != nil {
					zeroBytes(key)
				}
				loadDone <- loadErr
			}()

			select {
			case <-store.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for loadKey to block")
			}

			// Concurrent deleteMasterKey completes deletion and both evictions
			// while the in-flight loadKey goroutine still holds K1.
			deleteMasterKey(dataDir)

			// Unblock the stale loadKey goroutine so it attempts to backfill cache.
			close(store.release)

			select {
			case loadErr := <-loadDone:
				if loadErr != nil {
					t.Fatalf("%s returned unexpected error: %v", tc.name, loadErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %s to finish", tc.name)
			}

			cacheKey := canonicalDataDir(dataDir)
			unixKeyStoreMu.RLock()
			cachedKey, cached := masterKeyCache[cacheKey]
			unixKeyStoreMu.RUnlock()
			if cached {
				t.Fatalf("ghost key was backfilled into masterKeyCache (len=%d)", len(cachedKey))
			}
			if masterKeyPresent(dataDir) {
				t.Fatal("masterKeyPresent = true after deleteMasterKey, want false")
			}
		})
	}

	t.Run("concurrent read write delete stress", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dataDir := filepath.Join(t.TempDir(), "stress-dir")
		if err := ensureDataDir(dataDir); err != nil {
			t.Fatalf("ensureDataDir: %v", err)
		}

		const workers = 8
		const iters = 40
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			id := w
			go func() {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					switch (id + i) % 3 {
					case 0:
						if key, err := getMasterKey(dataDir); err == nil {
							zeroBytes(key)
						}
					case 1:
						if key, err := getOrCreateMasterKey(dataDir); err == nil {
							zeroBytes(key)
						}
					case 2:
						deleteMasterKey(dataDir)
					}
				}
			}()
		}
		wg.Wait()

		// Final delete must leave both store and cache completely clean.
		deleteMasterKey(dataDir)
		cacheKey := canonicalDataDir(dataDir)
		unixKeyStoreMu.RLock()
		_, cached := masterKeyCache[cacheKey]
		unixKeyStoreMu.RUnlock()
		if cached {
			t.Fatal("masterKeyCache entry remained after final deleteMasterKey")
		}
		if masterKeyPresent(dataDir) {
			t.Fatal("masterKeyPresent = true after final deleteMasterKey")
		}
	})
}

type lockedTrackingKeyStore struct {
	*memoryKeyStore
	lockedLoadCalls atomic.Int32
	plainLoadCalls  atomic.Int32
}

func (s *lockedTrackingKeyStore) loadKey(dataDir string) ([]byte, error) {
	s.plainLoadCalls.Add(1)
	return s.memoryKeyStore.loadKey(dataDir)
}

func (s *lockedTrackingKeyStore) loadKeyLocked(dataDir string) ([]byte, error) {
	s.lockedLoadCalls.Add(1)
	return s.memoryKeyStore.loadKey(dataDir)
}

func TestUnixStorageDecryptionRefreshesStaleKeyCacheAfterExternalRotation(t *testing.T) {
	seedRotatedFixture := func(t *testing.T) (paths, *lockedTrackingKeyStore, []byte, []byte, stateData, anchorBook) {
		t.Helper()
		base := newMemoryKeyStore()
		store := &lockedTrackingKeyStore{memoryKeyStore: base}
		t.Cleanup(setUnixKeyStore(store))

		dirs := paths{data: filepath.Join(t.TempDir(), "rotated-dir")}
		if err := ensureDataDir(dirs.data); err != nil {
			t.Fatalf("ensureDataDir: %v", err)
		}

		// Write initial files with K1 so K1 is populated in masterKeyCache.
		initialState := stateData{LastState: "sent", Sent: 100, Interval: 300, Version: "0.4.20"}
		initialAnchor := anchorBook{Login: "bind-k1"}
		if err := dirs.save(stateFile, initialState); err != nil {
			t.Fatalf("save state with K1: %v", err)
		}
		if err := dirs.save(anchorFile, initialAnchor); err != nil {
			t.Fatalf("save anchor with K1: %v", err)
		}
		if err := dirs.writeStorageSeal(); err != nil {
			t.Fatalf("writeStorageSeal with K1: %v", err)
		}

		k1, err := base.loadKey(dirs.data)
		if err != nil {
			t.Fatalf("load K1: %v", err)
		}
		t.Cleanup(func() { zeroBytes(k1) })

		// Simulate external process rotating the keystore key to K2 and rewriting
		// disk envelopes with K2 while leaving this process's masterKeyCache on K1.
		k2, err := generateRandomKey()
		if err != nil {
			t.Fatalf("generate K2: %v", err)
		}
		t.Cleanup(func() { zeroBytes(k2) })
		if bytes.Equal(k1, k2) {
			k2[0] ^= 0xff
		}

		base.mu.Lock()
		base.keys[filepath.Clean(dirs.data)] = bytes.Clone(k2)
		base.mu.Unlock()

		rotatedState := stateData{LastState: "waiting", Sent: 200, Interval: 600, Version: "0.4.21"}
		rotatedAnchor := anchorBook{Login: "bind-k2"}
		if err := dirs.saveWithKey(stateFile, rotatedState, k2); err != nil {
			t.Fatalf("saveWithKey state with K2: %v", err)
		}
		if err := dirs.saveWithKey(anchorFile, rotatedAnchor, k2); err != nil {
			t.Fatalf("saveWithKey anchor with K2: %v", err)
		}
		if err := dirs.saveWithKey(storageSealFile, newStorageSealMarker(), k2); err != nil {
			t.Fatalf("saveWithKey seal with K2: %v", err)
		}

		// Confirm cache still holds stale K1 before the test path runs.
		cacheKey := canonicalDataDir(dirs.data)
		unixKeyStoreMu.RLock()
		cached := bytes.Clone(masterKeyCache[cacheKey])
		unixKeyStoreMu.RUnlock()
		if !bytes.Equal(cached, k1) {
			t.Fatalf("expected stale K1 in masterKeyCache before rotation recovery")
		}
		return dirs, store, k1, k2, rotatedState, rotatedAnchor
	}

	assertCacheAndSaveUseK2 := func(t *testing.T, dirs paths, k1, k2 []byte) {
		t.Helper()
		cacheKey := canonicalDataDir(dirs.data)
		unixKeyStoreMu.RLock()
		cached := bytes.Clone(masterKeyCache[cacheKey])
		unixKeyStoreMu.RUnlock()
		if !bytes.Equal(cached, k2) {
			t.Fatalf("masterKeyCache was not updated to K2 after reload")
		}

		// Subsequent dirs.save must encrypt using K2, not stale K1.
		nextState := stateData{LastState: "sent", Sent: 300, Interval: 120, Version: "0.4.22"}
		if err := dirs.save(stateFile, nextState); err != nil {
			t.Fatalf("subsequent save after rotation failed: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(dirs.data, stateFile))
		if err != nil {
			t.Fatalf("read saved state: %v", err)
		}
		if _, err := openEnvelope(k1, stateFile, raw); err == nil {
			t.Fatal("subsequent save unexpectedly encrypted with stale K1")
		}
		plain, err := openEnvelope(k2, stateFile, raw)
		if err != nil {
			t.Fatalf("subsequent save ciphertext failed to open with K2: %v", err)
		}
		zeroBytes(plain)
	}

	t.Run("dirs.load refreshes stale cache", func(t *testing.T) {
		dirs, _, k1, k2, wantState, _ := seedRotatedFixture(t)
		var got stateData
		if err := dirs.load(stateFile, &got); err != nil {
			t.Fatalf("dirs.load after external rotation failed: %v", err)
		}
		if got.LastState != wantState.LastState || got.Sent != wantState.Sent || got.Interval != wantState.Interval || got.Version != wantState.Version {
			t.Fatalf("dirs.load state = %+v, want %+v", got, wantState)
		}
		assertCacheAndSaveUseK2(t, dirs, k1, k2)
	})

	t.Run("dirs.loadMigrating refreshes stale cache", func(t *testing.T) {
		dirs, _, k1, k2, _, wantAnchor := seedRotatedFixture(t)
		var got anchorBook
		migrated, err := dirs.loadMigrating(anchorFile, &got)
		if err != nil || migrated {
			t.Fatalf("dirs.loadMigrating after external rotation = (%v, %v), want (false, nil)", migrated, err)
		}
		if got.Login != wantAnchor.Login {
			t.Fatalf("dirs.loadMigrating anchor login = %q, want %q", got.Login, wantAnchor.Login)
		}
		assertCacheAndSaveUseK2(t, dirs, k1, k2)
	})

	t.Run("dirs.unseal refreshes stale cache", func(t *testing.T) {
		dirs, _, k1, k2, wantState, _ := seedRotatedFixture(t)
		raw, err := os.ReadFile(filepath.Join(dirs.data, stateFile))
		if err != nil {
			t.Fatalf("read state raw: %v", err)
		}
		plain, err := dirs.unseal(stateFile, raw)
		if err != nil {
			t.Fatalf("dirs.unseal after external rotation failed: %v", err)
		}
		defer zeroBytes(plain)
		var got stateData
		if !dirs.decodeProtected(stateFile, plain, &got) || got.LastState != wantState.LastState || got.Sent != wantState.Sent || got.Interval != wantState.Interval || got.Version != wantState.Version {
			t.Fatalf("dirs.unseal decoded state = %+v, want %+v", got, wantState)
		}
		assertCacheAndSaveUseK2(t, dirs, k1, k2)
	})

	t.Run("dirs.hasValidStorageSealWithLock(false) refreshes stale cache", func(t *testing.T) {
		dirs, store, k1, k2, _, _ := seedRotatedFixture(t)
		plainBefore := store.plainLoadCalls.Load()
		if !dirs.hasValidStorageSealWithLock(false) {
			t.Fatal("hasValidStorageSealWithLock(false) = false after external rotation, want true")
		}
		if got := store.plainLoadCalls.Load() - plainBefore; got != 1 {
			t.Fatalf("expected exactly 1 unlocked loadKey reload, got %d", got)
		}
		assertCacheAndSaveUseK2(t, dirs, k1, k2)
	})

	t.Run("dirs.hasValidStorageSealWithLock(true) refreshes via loadKeyLocked without deadlock", func(t *testing.T) {
		dirs, store, k1, k2, _, _ := seedRotatedFixture(t)
		unlock, err := acquireStorageKeyLock(dirs.data)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock: %v", err)
		}
		lockedBefore := store.lockedLoadCalls.Load()
		plainBefore := store.plainLoadCalls.Load()
		valid := dirs.hasValidStorageSealWithLock(true)
		unlock()

		if !valid {
			t.Fatal("hasValidStorageSealWithLock(true) = false after external rotation, want true")
		}
		if got := store.lockedLoadCalls.Load() - lockedBefore; got != 1 {
			t.Fatalf("expected exactly 1 loadKeyLocked reload, got %d", got)
		}
		if got := store.plainLoadCalls.Load() - plainBefore; got != 0 {
			t.Fatalf("expected 0 unlocked loadKey calls when locked=true, got %d", got)
		}
		assertCacheAndSaveUseK2(t, dirs, k1, k2)
	})

	t.Run("external key deletion evicts stale cache without creating new key", func(t *testing.T) {
		dirs, store, _, _, _, _ := seedRotatedFixture(t)
		// Simulate external `stop --all`: key removed from keystore, not recreated yet.
		if err := store.deleteKey(dirs.data); err != nil {
			t.Fatalf("deleteKey: %v", err)
		}
		createsBefore := store.createCalls

		var got stateData
		if err := dirs.load(stateFile, &got); !errors.Is(err, invalidStorage) {
			t.Fatalf("dirs.load after external key deletion = %v, want invalidStorage", err)
		}
		cacheKey := canonicalDataDir(dirs.data)
		unixKeyStoreMu.RLock()
		_, cached := masterKeyCache[cacheKey]
		unixKeyStoreMu.RUnlock()
		if cached {
			t.Fatal("stale masterKeyCache entry was not evicted when reload hit errKeyNotFound")
		}
		if store.createCalls != createsBefore {
			t.Fatalf("reload unexpectedly created a new key: createCalls=%d (was %d)", store.createCalls, createsBefore)
		}
	})

	t.Run("tampered ciphertext triggers at most one reload and does not loop", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dirs := paths{data: filepath.Join(t.TempDir(), "tamper-once-dir")}
		if err := dirs.save(stateFile, stateData{LastState: "sent", Interval: 300}); err != nil {
			t.Fatalf("save state: %v", err)
		}
		statePath := filepath.Join(dirs.data, stateFile)
		raw, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("read state: %v", err)
		}
		// Tamper with the auth tag so decryption fails while envelope magic remains intact.
		tampered := bytes.Clone(raw)
		tampered[len(tampered)-1] ^= 0xff
		if err := os.WriteFile(statePath, tampered, 0600); err != nil {
			t.Fatalf("write tampered state: %v", err)
		}

		store.mu.Lock()
		loadsBefore := store.loadCalls
		store.mu.Unlock()

		var got stateData
		if err := dirs.load(stateFile, &got); !errors.Is(err, invalidStorage) {
			t.Fatalf("dirs.load on tampered ciphertext = %v, want invalidStorage", err)
		}

		store.mu.Lock()
		loadsAfter := store.loadCalls
		store.mu.Unlock()
		if delta := loadsAfter - loadsBefore; delta != 1 {
			t.Fatalf("expected exactly 1 reload loadKey call on tampered ciphertext with cached key, got %d", delta)
		}
	})
}

type toggleableKeyStore struct {
	inner  storageKeyStore
	failed atomic.Bool
}

func (s *toggleableKeyStore) loadKey(dataDir string) ([]byte, error) {
	if s.failed.Load() {
		return nil, errors.New("transient keystore unavailable")
	}
	return s.inner.loadKey(dataDir)
}

func (s *toggleableKeyStore) createKey(dataDir string) ([]byte, error) {
	if s.failed.Load() {
		return nil, errors.New("transient keystore unavailable")
	}
	return s.inner.createKey(dataDir)
}

func (s *toggleableKeyStore) deleteKey(dataDir string) error {
	if s.failed.Load() {
		return errors.New("transient keystore unavailable")
	}
	return s.inner.deleteKey(dataDir)
}

func stubTransientKeyStoreOutage(t *testing.T) func(bool) {
	t.Helper()
	store := &toggleableKeyStore{inner: newMemoryKeyStore()}
	t.Cleanup(setUnixKeyStore(store))
	return func(outage bool) {
		store.failed.Store(outage)
		resetMasterKeyCache()
	}
}

func TestUnixCommonGetOrCreateMasterKeyLockedCiphertextGuard(t *testing.T) {
	t.Run("blocks createKey when protected file ciphertext exists", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dirs := paths{data: filepath.Join(t.TempDir(), "common-guard-protected")}
		if err := dirs.save(authorizationFile, sampleMembership("tok-common-guard-1")); err != nil {
			t.Fatalf("initial save: %v", err)
		}
		_ = os.Remove(filepath.Join(dirs.data, storageSealFile))
		if err := store.deleteKey(dirs.data); err != nil {
			t.Fatalf("deleteKey: %v", err)
		}
		resetMasterKeyCache()

		store.mu.Lock()
		createsBefore := store.createCalls
		store.mu.Unlock()

		unlock, err := acquireStorageKeyLock(dirs.data)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock: %v", err)
		}
		_, lockedErr := getOrCreateMasterKeyLocked(dirs.data)
		unlock()
		if !errors.Is(lockedErr, invalidStorage) {
			t.Fatalf("getOrCreateMasterKeyLocked expected invalidStorage, got %v", lockedErr)
		}
		if !strings.Contains(lockedErr.Error(), "agy-usage stop --consent") {
			t.Fatalf("getOrCreateMasterKeyLocked error %q missing recovery command", lockedErr.Error())
		}

		if err := dirs.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) {
			t.Fatalf("dirs.save expected invalidStorage, got %v", err)
		}

		store.mu.Lock()
		createsAfter := store.createCalls
		store.mu.Unlock()
		if createsAfter != createsBefore {
			t.Fatalf("common ciphertext guard allowed store.createKey: got %d new calls", createsAfter-createsBefore)
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, stateFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("must not write %s when common guard rejects creation, statErr=%v", stateFile, statErr)
		}
	})

	t.Run("blocks createKey when only storage-sealed.dat exists", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dirs := paths{data: filepath.Join(t.TempDir(), "common-guard-seal-only")}
		if err := dirs.save(authorizationFile, sampleMembership("tok-common-guard-seal")); err != nil {
			t.Fatalf("initial save: %v", err)
		}
		if err := dirs.writeStorageSeal(); err != nil {
			t.Fatalf("writeStorageSeal: %v", err)
		}
		for _, name := range protectedStorageFiles {
			_ = os.Remove(filepath.Join(dirs.data, name))
		}
		if err := store.deleteKey(dirs.data); err != nil {
			t.Fatalf("deleteKey: %v", err)
		}
		resetMasterKeyCache()

		store.mu.Lock()
		createsBefore := store.createCalls
		store.mu.Unlock()

		unlock, err := acquireStorageKeyLock(dirs.data)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock: %v", err)
		}
		_, lockedErr := getOrCreateMasterKeyLocked(dirs.data)
		unlock()
		if !errors.Is(lockedErr, invalidStorage) {
			t.Fatalf("getOrCreateMasterKeyLocked with seal only expected invalidStorage, got %v", lockedErr)
		}

		store.mu.Lock()
		createsAfter := store.createCalls
		store.mu.Unlock()
		if createsAfter != createsBefore {
			t.Fatalf("common ciphertext guard allowed store.createKey with %s present: got %d new calls", storageSealFile, createsAfter-createsBefore)
		}
	})

	t.Run("blocks createKey when storage-sealed.dat is a symlink", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		dirs := paths{data: filepath.Join(t.TempDir(), "common-guard-symlink-seal")}
		if err := ensureDataDir(dirs.data); err != nil {
			t.Fatalf("ensureDataDir: %v", err)
		}
		decoy := filepath.Join(t.TempDir(), "decoy-seal")
		if err := os.WriteFile(decoy, []byte(`{"v":1,"sealed":true}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(decoy, filepath.Join(dirs.data, storageSealFile)); err != nil {
			t.Fatal(err)
		}

		unlock, err := acquireStorageKeyLock(dirs.data)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock: %v", err)
		}
		_, lockedErr := getOrCreateMasterKeyLocked(dirs.data)
		unlock()
		if !errors.Is(lockedErr, invalidStorage) || !strings.Contains(lockedErr.Error(), "symlink") {
			t.Fatalf("getOrCreateMasterKeyLocked with symlink seal expected symlink invalidStorage, got %v", lockedErr)
		}
		store.mu.Lock()
		creates := store.createCalls
		store.mu.Unlock()
		if creates != 0 {
			t.Fatalf("expected 0 createKey calls for symlink seal, got %d", creates)
		}
	})

	t.Run("allows empty and legacy plaintext dirs to create key", func(t *testing.T) {
		store := newMemoryKeyStore()
		defer setUnixKeyStore(store)()

		emptyDir := filepath.Join(t.TempDir(), "common-guard-empty")
		unlock, err := acquireStorageKeyLock(emptyDir)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock(empty): %v", err)
		}
		key, err := getOrCreateMasterKeyLocked(emptyDir)
		unlock()
		if err != nil || len(key) != masterKeySize {
			t.Fatalf("getOrCreateMasterKeyLocked(empty) failed: len=%d err=%v", len(key), err)
		}
		zeroBytes(key)

		plainDirs := paths{data: filepath.Join(t.TempDir(), "common-guard-plain")}
		if err := ensureDataDir(plainDirs.data); err != nil {
			t.Fatalf("ensureDataDir(plain): %v", err)
		}
		plainJSON, err := json.Marshal(sampleMembership("tok-common-plain"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plainDirs.data, authorizationFile), plainJSON, 0600); err != nil {
			t.Fatal(err)
		}
		unlockPlain, err := acquireStorageKeyLock(plainDirs.data)
		if err != nil {
			t.Fatalf("acquireStorageKeyLock(plain): %v", err)
		}
		plainKey, err := getOrCreateMasterKeyLocked(plainDirs.data)
		unlockPlain()
		if err != nil || len(plainKey) != masterKeySize {
			t.Fatalf("getOrCreateMasterKeyLocked(plain) failed: len=%d err=%v", len(plainKey), err)
		}
		zeroBytes(plainKey)
	})
}
