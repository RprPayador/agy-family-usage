package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWriteAtomicSharingConflictRetryAndStaleCleanup(t *testing.T) {
	origRename := renameFile
	origSleep := sleepRetry
	origNow := ioNow
	t.Cleanup(func() {
		renameFile = origRename
		sleepRetry = origSleep
		ioNow = origNow
	})

	sleeps := 0
	sleepRetry = func(time.Duration) { sleeps++ }
	now := time.Now()
	ioNow = func() time.Time { return now }

	t.Run("recovers after transient sharing conflicts", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "state.json")
		sleeps = 0
		attempts := 0
		renameFile = func(oldpath, newpath string) error {
			attempts++
			if attempts <= 3 {
				if attempts%2 == 1 {
					return windows.ERROR_SHARING_VIOLATION
				}
				return windows.ERROR_ACCESS_DENIED
			}
			return os.Rename(oldpath, newpath)
		}
		if err := writeAtomic(target, []byte(`{"ok":true}`)); err != nil {
			t.Fatalf("writeAtomic failed after transient conflicts: %v", err)
		}
		if attempts != 4 || sleeps != 3 {
			t.Fatalf("unexpected retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != `{"ok":true}` {
			t.Fatalf("unexpected content: err=%v data=%q", err, string(got))
		}
	})

	t.Run("exhausted retries fail cleanly and delete temp file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "state.json")
		if err := os.WriteFile(target, []byte("keep-original"), 0600); err != nil {
			t.Fatal(err)
		}
		sleeps = 0
		attempts := 0
		renameFile = func(oldpath, newpath string) error {
			attempts++
			return windows.ERROR_SHARING_VIOLATION
		}
		err := writeAtomic(target, []byte("new-data"))
		if !errors.Is(err, invalidStorage) {
			t.Fatalf("expected invalidStorage, got %v", err)
		}
		if attempts != ioRetryTries+1 || sleeps != ioRetryTries {
			t.Fatalf("unexpected exhausted retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || string(got) != "keep-original" {
			t.Fatalf("original file altered: err=%v data=%q", readErr, string(got))
		}
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".agy-usage-") {
				t.Fatalf("leaked temp file: %s", entry.Name())
			}
		}
	})

	t.Run("cleans only stale .agy-usage-* temp files", func(t *testing.T) {
		dir := t.TempDir()
		renameFile = os.Rename
		stale := filepath.Join(dir, ".agy-usage-old")
		fresh := filepath.Join(dir, ".agy-usage-fresh")
		other := filepath.Join(dir, "keep.dat")
		for _, p := range []string{stale, fresh, other} {
			if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		oldAt := now.Add(-12 * time.Minute)
		freshAt := now.Add(-1 * time.Minute)
		_ = os.Chtimes(stale, oldAt, oldAt)
		_ = os.Chtimes(fresh, freshAt, freshAt)
		_ = os.Chtimes(other, oldAt, oldAt)

		if err := writeAtomic(filepath.Join(dir, "state.json"), []byte("ok")); err != nil {
			t.Fatalf("writeAtomic failed: %v", err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale temp file not removed: %v", err)
		}
		if _, err := os.Stat(fresh); err != nil {
			t.Fatalf("fresh temp file removed unexpectedly: %v", err)
		}
		if _, err := os.Stat(other); err != nil {
			t.Fatalf("unrelated file removed unexpectedly: %v", err)
		}
	})
}

func TestReadFileReplacementWindowRetryAndGrowingFile(t *testing.T) {
	origLstat := lstatFile
	origOpen := openFile
	origSleep := sleepRetry
	t.Cleanup(func() {
		lstatFile = origLstat
		openFile = origOpen
		sleepRetry = origSleep
	})

	sleeps := 0
	sleepRetry = func(time.Duration) { sleeps++ }

	t.Run("recovers from transient sharing conflict and ERROR_FILE_NOT_FOUND", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "data.json")
		if err := os.WriteFile(target, []byte(`{"v":1}`), 0600); err != nil {
			t.Fatal(err)
		}
		sleeps = 0
		lstatCalls := 0
		lstatFile = func(name string) (os.FileInfo, error) {
			lstatCalls++
			if lstatCalls == 1 {
				return nil, windows.ERROR_SHARING_VIOLATION
			}
			return os.Lstat(name)
		}
		openCalls := 0
		openFile = func(name string) (*os.File, error) {
			openCalls++
			if openCalls == 1 {
				return nil, windows.ERROR_ACCESS_DENIED
			}
			if openCalls <= 3 {
				return nil, windows.ERROR_FILE_NOT_FOUND
			}
			return os.Open(name)
		}
		got, err := readFile(target, 1024)
		if err != nil || string(got) != `{"v":1}` {
			t.Fatalf("readFile failed to recover: err=%v data=%q", err, string(got))
		}
		if lstatCalls != 2 || openCalls != 4 {
			t.Fatalf("unexpected call counts: lstat=%d open=%d", lstatCalls, openCalls)
		}
	})

	t.Run("fast-exits on ERROR_PATH_NOT_FOUND without waiting", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "data.json")
		if err := os.WriteFile(target, []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		sleeps = 0
		lstatFile = os.Lstat
		openCalls := 0
		openFile = func(name string) (*os.File, error) {
			openCalls++
			return nil, windows.ERROR_PATH_NOT_FOUND
		}
		_, err := readFile(target, 1024)
		if !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			t.Fatalf("expected ERROR_PATH_NOT_FOUND, got %v", err)
		}
		if openCalls != 1 || sleeps != 0 {
			t.Fatalf("ERROR_PATH_NOT_FOUND should not retry: openCalls=%d sleeps=%d", openCalls, sleeps)
		}
	})

	t.Run("allows growing file up to limit and rejects exceeding limit", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "active.log")
		if err := os.WriteFile(target, []byte("line1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		lstatFile = os.Lstat
		openFile = func(name string) (*os.File, error) {
			// Simulate append happening between Lstat and Open.
			f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
			if err == nil {
				_, _ = f.WriteString("line2-appended\n")
				_ = f.Close()
			}
			return os.Open(name)
		}
		got, err := readFile(target, 64)
		if err != nil || string(got) != "line1\nline2-appended\n" {
			t.Fatalf("readFile failed on growing file within limit: err=%v data=%q", err, string(got))
		}
		// Now verify exceeding limit returns invalidStorage.
		openFile = func(name string) (*os.File, error) {
			f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
			if err == nil {
				_, _ = f.WriteString(strings.Repeat("x", 100))
				_ = f.Close()
			}
			return os.Open(name)
		}
		if _, err := readFile(target, 64); !errors.Is(err, invalidStorage) {
			t.Fatalf("expected invalidStorage when file grows past limit, got %v", err)
		}
	})
}

func TestWindowsLoadMigratingBlocksPlaintextAfterSealOrEncryptedAuth(t *testing.T) {
	stubAuthenticatedSealer(t)

	dirs := paths{data: t.TempDir()}
	now := time.Now().Truncate(time.Second)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: testPermit(now),
			Upload: strings.Repeat("w", 64),
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatalf("save authorization: %v", err)
	}
	if err := dirs.writeStorageSeal(); err != nil {
		t.Fatalf("writeStorageSeal: %v", err)
	}
	if !dirs.hasValidStorageSeal() || !dirs.isStorageEncrypted() {
		t.Fatal("expected sealed Windows directory to report encrypted")
	}

	forgedAnchor, _ := json.Marshal(anchorBook{Login: anchorBinding(account)})
	anchorPath := filepath.Join(dirs.data, anchorFile)
	if err := os.WriteFile(anchorPath, forgedAnchor, 0600); err != nil {
		t.Fatal(err)
	}
	var ab anchorBook
	if migrated, err := dirs.loadMigrating(anchorFile, &ab); !errors.Is(err, invalidStorage) || migrated {
		t.Fatalf("loadMigrating(anchors.json) with seal = (%v, %v), want (false, invalidStorage)", migrated, err)
	}
	if raw, err := os.ReadFile(anchorPath); err != nil || !bytes.Equal(raw, forgedAnchor) {
		t.Fatalf("anchors.json was modified after rejected load: err=%v", err)
	}

	// Deleting seal marker while encrypted membership.dat remains still blocks downgrade.
	if err := os.Remove(filepath.Join(dirs.data, storageSealFile)); err != nil {
		t.Fatal(err)
	}
	if dirs.hasValidStorageSeal() {
		t.Fatal("expected hasValidStorageSeal() == false after deletion")
	}
	if !dirs.isStorageEncrypted() {
		t.Fatal("expected encrypted membership.dat to keep isStorageEncrypted() == true")
	}
	if migrated, err := dirs.loadMigrating(anchorFile, &ab); !errors.Is(err, invalidStorage) || migrated {
		t.Fatalf("loadMigrating(anchors.json) without seal = (%v, %v), want (false, invalidStorage)", migrated, err)
	}
}

func TestOpenLockHandleTransientConflictRetry(t *testing.T) {
	origCreate := createLockFile
	origSleep := sleepRetry
	origACL := dataDirACL
	t.Cleanup(func() {
		createLockFile = origCreate
		sleepRetry = origSleep
		dataDirACL = origACL
	})

	dataDirACL = nil
	sleeps := 0
	sleepRetry = func(time.Duration) { sleeps++ }

	t.Run("recovers after transient conflicts and passes FILE_SHARE_DELETE", func(t *testing.T) {
		dirs := paths{data: t.TempDir()}
		sleeps = 0
		attempts := 0
		transientErrs := []error{
			windows.ERROR_SHARING_VIOLATION,
			windows.ERROR_ACCESS_DENIED,
			windows.ERROR_LOCK_VIOLATION,
		}
		var gotShareMode uint32
		createLockFile = func(name *uint16, access, mode uint32, sa *windows.SecurityAttributes, createmode, attrs uint32, templatefile windows.Handle) (windows.Handle, error) {
			gotShareMode = mode
			attempts++
			if attempts <= len(transientErrs) {
				return windows.InvalidHandle, transientErrs[attempts-1]
			}
			return windows.CreateFile(name, access, mode, sa, createmode, attrs, templatefile)
		}

		handle, err := dirs.openLockHandle(syncLockFile)
		if err != nil {
			t.Fatalf("openLockHandle failed after transient conflicts: %v", err)
		}
		defer closeLock(handle)

		wantShare := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
		if gotShareMode != wantShare {
			t.Fatalf("unexpected share mode: got 0x%x, want 0x%x (must include FILE_SHARE_DELETE)", gotShareMode, wantShare)
		}
		if attempts != len(transientErrs)+1 || sleeps != len(transientErrs) {
			t.Fatalf("unexpected retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
	})

	t.Run("exhausted retries return underlying error", func(t *testing.T) {
		dirs := paths{data: t.TempDir()}
		sleeps = 0
		attempts := 0
		createLockFile = func(name *uint16, access, mode uint32, sa *windows.SecurityAttributes, createmode, attrs uint32, templatefile windows.Handle) (windows.Handle, error) {
			attempts++
			return windows.InvalidHandle, windows.ERROR_SHARING_VIOLATION
		}

		handle, err := dirs.openLockHandle(syncLockFile)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("expected ERROR_SHARING_VIOLATION, got handle=%v err=%v", handle, err)
		}
		if handle != 0 {
			t.Fatalf("expected zero handle on error, got %v", handle)
		}
		if attempts != ioRetryTries+1 || sleeps != ioRetryTries {
			t.Fatalf("unexpected exhausted retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
	})

	t.Run("recreates missing directory on ERROR_PATH_NOT_FOUND and retries transient conflict", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "nested-data")
		dirs := paths{data: dataDir}
		sleeps = 0
		attempts := 0
		createLockFile = func(name *uint16, access, mode uint32, sa *windows.SecurityAttributes, createmode, attrs uint32, templatefile windows.Handle) (windows.Handle, error) {
			attempts++
			switch attempts {
			case 1:
				// Simulate directory removed concurrently before CreateFile runs.
				_ = os.RemoveAll(dataDir)
				return windows.InvalidHandle, windows.ERROR_PATH_NOT_FOUND
			case 2:
				// Directory should now be recreated; inject one transient conflict on the retry.
				if _, statErr := os.Stat(dataDir); statErr != nil {
					t.Errorf("expected dataDir to be recreated before retry: %v", statErr)
				}
				return windows.InvalidHandle, windows.ERROR_SHARING_VIOLATION
			default:
				return windows.CreateFile(name, access, mode, sa, createmode, attrs, templatefile)
			}
		}

		handle, err := dirs.openLockHandle(syncLockFile)
		if err != nil {
			t.Fatalf("openLockHandle failed after ERROR_PATH_NOT_FOUND recovery: %v", err)
		}
		defer closeLock(handle)

		if attempts != 3 || sleeps != 1 {
			t.Fatalf("unexpected retry counts on path recovery: attempts=%d sleeps=%d", attempts, sleeps)
		}
	})
}

func TestRemoveFileWithRetryAndStateCleanupErrors(t *testing.T) {
	origRemove := removeFile
	origSleep := sleepRetry
	t.Cleanup(func() {
		removeFile = origRemove
		sleepRetry = origSleep
	})

	sleeps := 0
	sleepRetry = func(time.Duration) { sleeps++ }

	t.Run("removeFileWithRetry recovers from transient conflicts", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "state.dat")
		if err := os.WriteFile(target, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		sleeps = 0
		attempts := 0
		transientErrs := []error{
			windows.ERROR_SHARING_VIOLATION,
			windows.ERROR_ACCESS_DENIED,
			windows.ERROR_LOCK_VIOLATION,
		}
		removeFile = func(path string) error {
			attempts++
			if attempts <= len(transientErrs) {
				return transientErrs[attempts-1]
			}
			return os.Remove(path)
		}
		if err := removeFileWithRetry(target); err != nil {
			t.Fatalf("removeFileWithRetry failed after transient conflicts: %v", err)
		}
		if attempts != len(transientErrs)+1 || sleeps != len(transientErrs) {
			t.Fatalf("unexpected retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
		if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected target to be deleted, stat err=%v", err)
		}
	})

	t.Run("removeFileWithRetry ignores os.ErrNotExist", func(t *testing.T) {
		sleeps = 0
		attempts := 0
		removeFile = func(string) error {
			attempts++
			return windows.ERROR_FILE_NOT_FOUND
		}
		if err := removeFileWithRetry(filepath.Join(t.TempDir(), "gone.dat")); err != nil {
			t.Fatalf("expected nil for missing file, got %v", err)
		}
		if attempts != 1 || sleeps != 0 {
			t.Fatalf("missing file should not retry: attempts=%d sleeps=%d", attempts, sleeps)
		}
	})

	t.Run("removeFileWithRetry returns error when retries are exhausted", func(t *testing.T) {
		sleeps = 0
		attempts := 0
		removeFile = func(string) error {
			attempts++
			return windows.ERROR_SHARING_VIOLATION
		}
		err := removeFileWithRetry(filepath.Join(t.TempDir(), "locked.dat"))
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("expected ERROR_SHARING_VIOLATION, got %v", err)
		}
		if attempts != ioRetryTries+1 || sleeps != ioRetryTries {
			t.Fatalf("unexpected exhausted retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
	})

	const foreignAccount = "other@example.com"

	t.Run("pruneForeignVerifiedCallsUnlocked returns error on persistent failure", func(t *testing.T) {
		dirs := testPaths(t)
		foreignBook := verifiedCallBook{
			Login: verifiedCallsBinding(foreignAccount),
			Calls: map[string]call{},
		}
		if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
			t.Fatal(err)
		}
		removeFile = func(path string) error {
			if filepath.Base(path) == verifiedCallsFile {
				return windows.ERROR_SHARING_VIOLATION
			}
			return os.Remove(path)
		}
		err := dirs.pruneForeignVerifiedCallsUnlocked(account)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("expected ERROR_SHARING_VIOLATION, got %v", err)
		}
	})

	t.Run("joinHistory returns storage status on persistent cleanup failure", func(t *testing.T) {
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
				return windows.ERROR_SHARING_VIOLATION
			}
			return os.Remove(path)
		}

		st, err := dirs.joinHistory(invite, scope{CLI: true, Desktop: true}, true)
		if st.State != "storage" || !errors.Is(err, invalidStorage) {
			t.Fatalf("expected storage/invalidStorage, got st=%+v err=%v", st, err)
		}
		for _, name := range []string{stateFile, personalViewFile} {
			if _, statErr := os.Stat(filepath.Join(dirs.data, name)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s to be removed despite personal.dat failure, statErr=%v", name, statErr)
			}
		}
		// Multi-account joinHistory must preserve foreign accounts' verified-calls.json.
		if _, statErr := os.Stat(filepath.Join(dirs.data, verifiedCallsFile)); statErr != nil {
			t.Fatalf("expected foreign %s to be preserved, statErr=%v", verifiedCallsFile, statErr)
		}
	})

	t.Run("stop returns storage status on persistent cleanup failure while removing other files", func(t *testing.T) {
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
				return windows.ERROR_SHARING_VIOLATION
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
