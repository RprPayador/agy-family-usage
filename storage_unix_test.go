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
