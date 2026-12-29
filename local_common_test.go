package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveFileWithRetryAndCleanupPropagation(t *testing.T) {
	origRemove := removeFile
	origSleep := sleepRetry
	t.Cleanup(func() {
		removeFile = origRemove
		sleepRetry = origSleep
	})
	sleepRetry = func(time.Duration) {}

	t.Run("ignores os.ErrNotExist and propagates persistent error", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing.dat")
		removeFile = os.Remove
		if err := removeFileWithRetry(missing); err != nil {
			t.Fatalf("expected nil for missing file, got %v", err)
		}

		permErr := errors.New("remove blocked")
		removeFile = func(string) error { return permErr }
		if err := removeFileWithRetry(filepath.Join(dir, "locked.dat")); !errors.Is(err, permErr) {
			t.Fatalf("expected %v, got %v", permErr, err)
		}
	})

	const foreignAccount = "other@example.com"

	t.Run("pruneForeignVerifiedCallsUnlocked propagates remove error", func(t *testing.T) {
		dirs := testPaths(t)
		foreignBook := verifiedCallBook{
			Login: verifiedCallsBinding(foreignAccount),
			Calls: map[string]call{},
		}
		if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
			t.Fatal(err)
		}
		removeErr := errors.New("cannot remove verified-calls")
		removeFile = func(path string) error {
			if filepath.Base(path) == verifiedCallsFile {
				return removeErr
			}
			return os.Remove(path)
		}
		if err := dirs.pruneForeignVerifiedCallsUnlocked(account); !errors.Is(err, removeErr) {
			t.Fatalf("expected %v, got %v", removeErr, err)
		}
	})

	t.Run("joinHistory attempts all cleanups and returns storage on remove error", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		slotKey := loginSlotKey(account)
		if err := dirs.saveSlotState(slotKey, stateData{LastState: "waiting"}, false); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalFile, slotKey, personalCache{Binding: "old"}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalViewFile, slotKey, personalCache{Binding: "old"}); err != nil {
			t.Fatal(err)
		}
		foreignBook := verifiedCallBook{
			Accounts: map[string]map[string]call{
				verifiedCallsBinding(foreignAccount): {
					"foreign-1": {ID: "foreign-1", Model: "gemini-2.5-pro", At: now},
				},
			},
		}
		if err := dirs.saveVerifiedCallsUnlocked(foreignBook); err != nil {
			t.Fatal(err)
		}

		family := newFakeFamily(now)
		server := httptest.NewServer(family)
		t.Cleanup(server.Close)
		invite := server.URL + "#" + family.secret + family.permit.Code

		removeFile = func(path string) error {
			if filepath.Base(path) == personalFile {
				return errors.New("busy personal.dat")
			}
			return os.Remove(path)
		}

		st, err := dirs.joinHistory(invite, scope{CLI: true, Desktop: true}, true)
		if st.State != "storage" || !errors.Is(err, invalidStorage) {
			t.Fatalf("expected storage/invalidStorage, got st=%+v err=%v", st, err)
		}
		for _, name := range []string{stateFile, personalViewFile} {
			if _, statErr := os.Stat(filepath.Join(dirs.data, name)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s to be cleaned up despite personal.dat error, statErr=%v", name, statErr)
			}
		}
		// Multi-account joinHistory must preserve foreign accounts' verified-calls.json.
		if _, statErr := os.Stat(filepath.Join(dirs.data, verifiedCallsFile)); statErr != nil {
			t.Fatalf("expected foreign %s to be preserved, statErr=%v", verifiedCallsFile, statErr)
		}
	})

	t.Run("pruneForeignVerifiedCallsUnlocked returns error when remove fails", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		foreignBook := verifiedCallBook{
			Accounts: map[string]map[string]call{
				verifiedCallsBinding(foreignAccount): {
					"foreign-1": {ID: "foreign-1", Model: "gemini-2.5-pro", At: now},
				},
			},
		}
		if err := dirs.saveVerifiedCallsUnlocked(foreignBook); err != nil {
			t.Fatal(err)
		}

		removeFile = func(path string) error {
			if filepath.Base(path) == verifiedCallsFile {
				return errors.New("busy verified-calls.json")
			}
			return os.Remove(path)
		}

		if err := dirs.pruneForeignVerifiedCallsUnlocked(account); err == nil {
			t.Fatalf("expected remove error from pruneForeignVerifiedCallsUnlocked, got nil")
		}
	})

	t.Run("stop attempts all files and returns storage on persistent remove failure", func(t *testing.T) {
		dirs := testPaths(t)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		stateFiles := []string{authorizationFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile}
		for _, name := range stateFiles {
			if err := os.WriteFile(filepath.Join(dirs.data, name), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
		}

		removeFile = func(path string) error {
			if filepath.Base(path) == personalFile {
				return errors.New("busy personal.dat")
			}
			return os.Remove(path)
		}

		st := dirs.stop("off")
		if st.State != invalidStorage.Error() {
			t.Fatalf("expected %q, got %+v", invalidStorage.Error(), st)
		}
		for _, name := range stateFiles {
			_, statErr := os.Stat(filepath.Join(dirs.data, name))
			if name == personalFile {
				if statErr != nil {
					t.Fatalf("expected %s to remain on simulated failure, got %v", name, statErr)
				}
				continue
			}
			if !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s to be removed despite personal.dat failure, statErr=%v", name, statErr)
			}
		}
	})
}

func TestProtectedStorageLockMapping(t *testing.T) {
	want := map[string]string{
		authorizationFile:   membershipLockFile,
		membershipSlotsFile: membershipLockFile,
		stateFile:           syncLockFile,
		historyFile:         syncLockFile,
		anchorFile:          desktopEvidenceLockFile,
		verifiedCallsFile:   verifiedCallsLockFile,
		quotaCacheFile:      quotaLockFile,
		personalFile:        personalViewLockFile,
		personalViewFile:    personalViewLockFile,
	}
	for _, name := range protectedStorageFiles {
		got := protectedStorageLock(name)
		if got != want[name] || got == "" {
			t.Fatalf("protectedStorageLock(%q) = %q, want %q", name, got, want[name])
		}
	}
	if got := protectedStorageLock("unknown.dat"); got != "" {
		t.Fatalf("protectedStorageLock(unknown.dat) = %q, want empty", got)
	}
}

func TestPathsHeldLocksMask(t *testing.T) {
	allLocks := []string{
		syncLockFile,
		desktopEvidenceLockFile,
		verifiedCallsLockFile,
		quotaLockFile,
		personalViewLockFile,
		membershipLockFile,
	}
	base := paths{data: t.TempDir()}
	for _, lockFile := range allLocks {
		if base.hasHeldLock(lockFile) {
			t.Fatalf("base paths unexpectedly reports holding %s", lockFile)
		}
		withOne := base.withHeldLock(lockFile)
		if !withOne.hasHeldLock(lockFile) {
			t.Fatalf("withHeldLock(%s) did not set mask", lockFile)
		}
		if base.hasHeldLock(lockFile) {
			t.Fatalf("withHeldLock(%s) mutated receiver value", lockFile)
		}
		for _, other := range allLocks {
			if other != lockFile && withOne.hasHeldLock(other) {
				t.Fatalf("withHeldLock(%s) unexpectedly set %s", lockFile, other)
			}
		}
	}
	if base.withHeldLock("unknown.lock").hasHeldLock("unknown.lock") {
		t.Fatal("unknown lock file should not set any heldLockMask bit")
	}
}

func TestIsCloudSyncPath(t *testing.T) {
	cloudPaths := []string{
		filepath.Join("Users", "alice", "Dropbox", "agy"),
		filepath.Join("Users", "alice", "OneDrive", "agy"),
		filepath.Join("Users", "alice", "OneDrive - Personal", "agy"),
		filepath.Join("Users", "alice", "OneDrive-Contoso", "agy"),
		filepath.Join("Users", "alice", "Google Drive", "agy"),
		filepath.Join("Users", "alice", "GoogleDrive", "agy"),
		filepath.Join("Users", "alice", "My Drive", "agy"),
		filepath.Join("Users", "alice", "iCloud Drive", "agy"),
		filepath.Join("Users", "alice", "Library", "Mobile Documents", "com~apple~CloudDocs", "agy"),
		filepath.Join("Users", "alice", "Library", "CloudStorage", "Dropbox", "agy"),
		filepath.Join("Users", "alice", "Box", "agy"),
		filepath.Join("Users", "alice", "Box Sync", "agy"),
		filepath.Join("Users", "alice", "Nextcloud", "agy"),
		filepath.Join("Users", "alice", "ownCloud", "agy"),
		filepath.Join("Users", "alice", "pCloudDrive", "agy"),
		filepath.Join("Users", "alice", "MEGA", "agy"),
		filepath.Join("Users", "alice", "Syncthing", "agy"),
		filepath.Join("Users", "alice", "坚果云", "agy"),
		filepath.Join("Users", "alice", "百度网盘", "agy"),
	}
	for _, p := range cloudPaths {
		if !isCloudSyncPath(p) {
			t.Fatalf("expected isCloudSyncPath(%q) = true, got false", p)
		}
	}

	safePaths := []string{
		filepath.Join("Users", "alice", "AppData", "Local", "agy-family-usage"),
		filepath.Join("Users", "alice", "private", "agy-data"),
		filepath.Join("Users", "alice", "OneDriveBackup", "agy"),
		filepath.Join("Users", "alice", "Library", "Application Support", "agy-family-usage"),
	}
	for _, p := range safePaths {
		if isCloudSyncPath(p) {
			t.Fatalf("expected isCloudSyncPath(%q) = false, got true", p)
		}
	}
}
