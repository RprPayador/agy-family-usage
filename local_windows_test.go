package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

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

func TestWindowsConcurrentFirstMigrationLoadMigratingSucceeds(t *testing.T) {
	stubAuthenticatedSealer(t)

	dirs := paths{data: t.TempDir()}
	wantAnchor := anchorBook{Login: anchorBinding(account)}
	wantVC := verifiedCallBook{Login: verifiedCallsBinding(account)}
	anchorJSON, _ := json.Marshal(wantAnchor)
	vcJSON, _ := json.Marshal(wantVC)
	if err := os.WriteFile(filepath.Join(dirs.data, anchorFile), anchorJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirs.data, verifiedCallsFile), vcJSON, 0600); err != nil {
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
			var ab anchorBook
			migrated, err := dirs.loadMigrating(anchorFile, &ab)
			if err != nil {
				errs <- err
				return
			}
			if migrated {
				if err := dirs.migrateLegacyStorage(anchorFile, ab); err != nil {
					errs <- err
					return
				}
			}
			var vc verifiedCallBook
			migrated, err = dirs.loadMigrating(verifiedCallsFile, &vc)
			if err != nil {
				errs <- err
				return
			}
			if migrated {
				if err := dirs.migrateLegacyStorage(verifiedCallsFile, vc); err != nil {
					errs <- err
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Windows migration error: %v", err)
	}
	if !dirs.hasValidStorageSeal() {
		t.Fatal("expected valid storage-sealed.dat after concurrent Windows migration")
	}
}

func testWindowsMembership(seed string) membership {
	now := time.Now().Truncate(time.Second)
	return membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: testPermit(now),
			Upload: digest(seed),
		},
	}
}

func TestWindowsMigrateLegacyStorageSecondaryErrorBlocksSeal(t *testing.T) {
	stubAuthenticatedSealer(t)
	origRename := renameFile
	origSleep := sleepRetry
	t.Cleanup(func() {
		renameFile = origRename
		sleepRetry = origSleep
	})
	sleepRetry = func(time.Duration) {}

	dirs := paths{data: t.TempDir()}
	member := testWindowsMembership("tok-win-secondary-fail")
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
			return windows.ERROR_SHARING_VIOLATION
		}
		return os.Rename(oldpath, newpath)
	}

	if err := dirs.migrateLegacyStorage(authorizationFile, member); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected invalidStorage on secondary save failure, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dirs.data, storageSealFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("storage-sealed.dat must not be written on secondary save failure, statErr=%v", statErr)
	}
	if raw, readErr := os.ReadFile(statePath); readErr != nil || !bytes.Equal(raw, plainState) {
		t.Fatalf("failed secondary state file should remain unchanged, err=%v", readErr)
	}
}

func TestWindowsMigrateLegacyStorageBusinessLockCoordination(t *testing.T) {
	stubAuthenticatedSealer(t)

	t.Run("waits for held business lock and preserves concurrent secondary write", func(t *testing.T) {
		dirs := paths{data: t.TempDir()}
		member := testWindowsMembership("tok-win-biz-wait")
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
		origTimeout := stateLockTimeout
		stateLockTimeout = 40 * time.Millisecond
		t.Cleanup(func() { stateLockTimeout = origTimeout })

		dirs := paths{data: t.TempDir()}
		member := testWindowsMembership("tok-win-biz-timeout")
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

func seedWindowsLegacyPlaintextDir(t *testing.T, dirs paths, member membership, now time.Time) {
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
	proofID := digest("win-legacy-desktop-resp-1")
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
			"win-legacy-call-1": {
				ID:     "win-legacy-call-1",
				Model:  "gemini-2.5-pro",
				At:     now.Add(-5 * time.Minute).UTC(),
				tokens: tokens{Input: 120, Output: 30},
			},
		},
	})
}

func assertWindowsLegacyLedgersPreserved(t *testing.T, dirs paths, member membership) {
	t.Helper()
	if !dirs.hasValidStorageSeal() {
		t.Fatal("expected valid storage-sealed.dat after Windows migration")
	}
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) == 0 {
		t.Fatalf("loadMemberships after migration failed: slots=%d err=%v", len(store.Slots), err)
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

func TestWindowsLegacyPlaintextUpgradeNoSelfConflict(t *testing.T) {
	stubAuthenticatedSealer(t)
	now := time.Now().Truncate(time.Second)

	t.Run("held sync.lock with readCachedQuotaContext migrates all six plaintext files without timeout", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := testWindowsMembership("tok-win-sync-quota")
		seedWindowsLegacyPlaintextDir(t, dirs, member, now)

		unlock, err := dirs.lock()
		if err != nil {
			t.Fatalf("acquire sync.lock: %v", err)
		}
		sDirs := dirs.withHeldLock(syncLockFile)
		started := time.Now()
		cached, ok := sDirs.readCachedQuotaContext(context.Background(), member, account, time.Hour, stateLockTimeout)
		elapsed := time.Since(started)
		unlock()
		if !ok || cached.Raw == "" {
			t.Fatalf("readCachedQuotaContext failed: ok=%v cached=%+v", ok, cached)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("readCachedQuotaContext under sync.lock took %v (possible lock self-conflict)", elapsed)
		}
		assertWindowsLegacyLedgersPreserved(t, dirs, member)
	})

	t.Run("held sync.lock with loadAnchorsContext migrates all six plaintext files without timeout", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := testWindowsMembership("tok-win-sync-anchors")
		seedWindowsLegacyPlaintextDir(t, dirs, member, now)

		unlock, err := dirs.lock()
		if err != nil {
			t.Fatalf("acquire sync.lock: %v", err)
		}
		sDirs := dirs.withHeldLock(syncLockFile)
		started := time.Now()
		anchors := sDirs.loadAnchorsContext(context.Background())
		elapsed := time.Since(started)
		unlock()
		if len(anchors.Proofs) == 0 {
			t.Fatalf("loadAnchorsContext returned empty proofs: %+v", anchors)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("loadAnchorsContext under sync.lock took %v (possible lock self-conflict)", elapsed)
		}
		assertWindowsLegacyLedgersPreserved(t, dirs, member)
	})

	t.Run("held sync.lock with mergeAndPersistVerifiedCallsWithErr migrates all six plaintext files without timeout", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		member := testWindowsMembership("tok-win-sync-vc")
		seedWindowsLegacyPlaintextDir(t, dirs, member, now)

		unlock, err := dirs.lock()
		if err != nil {
			t.Fatalf("acquire sync.lock: %v", err)
		}
		sDirs := dirs.withHeldLock(syncLockFile)
		started := time.Now()
		merged, err := sDirs.mergeAndPersistVerifiedCallsWithErr(context.Background(), account, nil, nil, now.Add(-time.Hour), now)
		elapsed := time.Since(started)
		unlock()
		if err != nil || len(merged) == 0 {
			t.Fatalf("mergeAndPersistVerifiedCallsWithErr failed: merged=%+v err=%v", merged, err)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("mergeAndPersistVerifiedCallsWithErr under sync.lock took %v (possible lock self-conflict)", elapsed)
		}
		assertWindowsLegacyLedgersPreserved(t, dirs, member)
	})

	t.Run("syncRun succeeds after migration and preserves all ledgers", func(t *testing.T) {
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
		seedWindowsLegacyPlaintextDir(t, dirs, member, now)

		// Trigger first migration while holding sync.lock (as syncRun does), then run full syncRun.
		unlock, err := dirs.lock()
		if err != nil {
			t.Fatalf("acquire sync.lock: %v", err)
		}
		sDirs := dirs.withHeldLock(syncLockFile)
		_ = sDirs.loadAnchorsContext(context.Background())
		unlock()

		started := time.Now()
		st := dirs.syncRun(false)
		elapsed := time.Since(started)
		if elapsed >= 2*time.Second {
			t.Fatalf("syncRun took %v (possible lock self-conflict)", elapsed)
		}
		if st.State == "storage" || st.State == "busy" || st.State == "off" {
			t.Fatalf("syncRun failed: %+v", st)
		}
		assertWindowsLegacyLedgersPreserved(t, dirs, member)
	})
}

func stubTransientKeyStoreOutage(t *testing.T) func(bool) {
	t.Helper()
	var failed atomic.Bool
	prev := storageSealer
	storageSealer = func(data []byte, encrypt bool) ([]byte, error) {
		if failed.Load() {
			return nil, invalidStorage
		}
		return prev(data, encrypt)
	}
	t.Cleanup(func() { storageSealer = prev })
	return func(outage bool) {
		failed.Store(outage)
	}
}

func readWindowsDirDACLSDDL(t *testing.T, dir string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		t.Fatalf("GetNamedSecurityInfo(%q) failed: sd=%v err=%v", dir, sd, err)
	}
	return sd.String()
}

func createWindowsJunction(t *testing.T, linkPath, targetPath string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetPath).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J %q %q failed: %v (%s)", linkPath, targetPath, err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(linkPath) })
}

func TestWindowsCustomDataDirValidationAndACLGuardrails(t *testing.T) {
	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	privateBase, err := os.MkdirTemp(realHome, ".agy-usage-win-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateBase) })

	// 1. Valid custom local private subdirectory (existing & non-existent) succeeds,
	// preserves defaultData/trustedDataDir isolation, and applies protected user-only DACL.
	t.Run("accepts valid private custom directory and applies protected user DACL", func(t *testing.T) {
		validExisting := filepath.Join(privateBase, "valid-existing")
		if err := os.Mkdir(validExisting, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AGY_FAMILY_USAGE_DATA", validExisting)
		dirs, err := layout()
		if err != nil {
			t.Fatalf("layout() rejected valid existing custom dir: %v", err)
		}
		if dirs.data != validExisting {
			t.Fatalf("dirs.data = %q, want %q", dirs.data, validExisting)
		}
		wantDefault := filepath.Join(os.Getenv("LOCALAPPDATA"), "agy-family-usage")
		if !pathEqual(dirs.defaultData, wantDefault) || !pathEqual(dirs.trustedDataDir(), wantDefault) {
			t.Fatalf("trustedDataDir isolation broken: defaultData=%q trustedDataDir=%q want=%q",
				dirs.defaultData, dirs.trustedDataDir(), wantDefault)
		}
		if err := ensureDataDir(dirs.data); err != nil {
			t.Fatalf("ensureDataDir(%q) failed: %v", dirs.data, err)
		}

		sd, err := windows.GetNamedSecurityInfo(dirs.data, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil || sd == nil {
			t.Fatalf("GetNamedSecurityInfo failed: %v", err)
		}
		ctrl, _, err := sd.Control()
		if err != nil {
			t.Fatalf("sd.Control failed: %v", err)
		}
		if ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected SE_DACL_PROTECTED on %q, control=0x%x", dirs.data, ctrl)
		}
		token, err := windows.OpenCurrentProcessToken()
		if err != nil {
			t.Fatalf("OpenCurrentProcessToken failed: %v", err)
		}
		defer token.Close()
		user, err := token.GetTokenUser()
		if err != nil {
			t.Fatalf("GetTokenUser failed: %v", err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil {
			t.Fatalf("sd.DACL failed: dacl=%v err=%v", dacl, err)
		}
		if dacl.AceCount == 0 {
			t.Fatalf("expected non-empty DACL on %q", dirs.data)
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatalf("GetAce(%d) failed: %v", i, err)
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				t.Fatalf("unexpected ACE[%d] type %d, want ACCESS_ALLOWED_ACE_TYPE", i, ace.Header.AceType)
			}
			aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !windows.EqualSid(aceSID, user.User.Sid) {
				t.Fatalf("expected ACE[%d] trustee SID %s to match current user SID %s", i, aceSID.String(), user.User.Sid.String())
			}
		}

		// Non-existent nested directory under a valid private ancestor is also accepted.
		validNew := filepath.Join(privateBase, "nested-new", "agy-data")
		t.Setenv("AGY_FAMILY_USAGE_DATA", "  "+validNew+"  ")
		newDirs, err := layout()
		if err != nil || newDirs.data != validNew {
			t.Fatalf("layout() rejected valid non-existent custom dir: dirs=%+v err=%v", newDirs, err)
		}
		if err := ensureDataDir(newDirs.data); err != nil {
			t.Fatalf("ensureDataDir(%q) failed: %v", newDirs.data, err)
		}
	})

	// 2. Reject invalid/dangerous AGY_FAMILY_USAGE_DATA paths and preserve existing ACLs.
	t.Run("rejects dangerous AGY_FAMILY_USAGE_DATA paths without modifying ACLs", func(t *testing.T) {
		syncConsumer := filepath.Join(privateBase, "SyncConsumerRoot")
		syncCommercial := filepath.Join(privateBase, "SyncCommercialRoot")
		syncDefault := filepath.Join(privateBase, "SyncDefaultRoot")
		for _, d := range []string{syncConsumer, syncCommercial, syncDefault} {
			if err := os.Mkdir(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("OneDrive", syncDefault)
		t.Setenv("OneDriveConsumer", syncConsumer)
		t.Setenv("OneDriveCommercial", syncCommercial)

		regularFile := filepath.Join(privateBase, "not-a-dir.txt")
		if err := os.WriteFile(regularFile, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}

		privateTarget := filepath.Join(privateBase, "junction-target")
		if err := os.Mkdir(privateTarget, 0700); err != nil {
			t.Fatal(err)
		}
		junctionDirect := filepath.Join(privateBase, "junction-direct")
		createWindowsJunction(t, junctionDirect, privateTarget)

		syncExistingSubdir := filepath.Join(syncDefault, "existing-subdir")
		if err := os.Mkdir(syncExistingSubdir, 0700); err != nil {
			t.Fatal(err)
		}
		junctionToCloud := filepath.Join(privateBase, "junction-to-cloud")
		createWindowsJunction(t, junctionToCloud, syncDefault)

		tempTarget := t.TempDir()
		tempExistingSubdir := filepath.Join(tempTarget, "existing-subdir")
		if err := os.Mkdir(tempExistingSubdir, 0700); err != nil {
			t.Fatal(err)
		}
		junctionToTemp := filepath.Join(privateBase, "junction-to-temp")
		createWindowsJunction(t, junctionToTemp, tempTarget)

		driveRoot := filepath.VolumeName(privateBase) + `\`
		rejectedPaths := []string{
			`relative\path`,
			`C:relative-drive-path`,
			`\\server\share\agy-data`,
			`\\?\` + filepath.Join(privateBase, "device-extended"),
			`\\.\` + filepath.Join(privateBase, "device-dot"),
			driveRoot,
			realHome,
			os.Getenv("APPDATA"),
			os.Getenv("LOCALAPPDATA"),
			os.Getenv("SystemRoot"),
			filepath.Join(os.Getenv("SystemRoot"), "Temp"),
			os.Getenv("ProgramFiles"),
			filepath.Join(os.Getenv("ProgramFiles"), "agy-data"),
			os.Getenv("ProgramData"),
			filepath.Join(os.Getenv("ProgramData"), "agy-data"),
			os.Getenv("PUBLIC"),
			filepath.Join(os.Getenv("PUBLIC"), "agy-data"),
			os.Getenv("TEMP"),
			filepath.Join(os.Getenv("TEMP"), "agy-data"),
			filepath.Join(privateBase, "Dropbox", "agy-data"),
			filepath.Join(privateBase, "Google Drive", "agy-data"),
			filepath.Join(privateBase, "OneDrive - Personal", "agy-data"),
			syncDefault,
			filepath.Join(syncDefault, "agy-data"),
			filepath.Join(syncConsumer, "agy-data"),
			filepath.Join(syncCommercial, "agy-data"),
			regularFile,
			filepath.Join(regularFile, "child"),
			junctionDirect,
			filepath.Join(junctionToCloud, "child"),
			filepath.Join(junctionToCloud, "existing-subdir"),
			filepath.Join(junctionToCloud, "existing-subdir", "new-child"),
			filepath.Join(junctionToTemp, "child"),
			filepath.Join(junctionToTemp, "existing-subdir"),
			filepath.Join(junctionToTemp, "existing-subdir", "new-child"),
		}
		if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
			rejectedPaths = append(rejectedPaths, pf86, filepath.Join(pf86, "agy-data"))
		}
		if tmpDir := os.Getenv("TMP"); tmpDir != "" {
			rejectedPaths = append(rejectedPaths, tmpDir, filepath.Join(tmpDir, "agy-data"))
		}

		// Record ACL before layout() checks on existing rejected directories.
		beforeSyncACL := readWindowsDirDACLSDDL(t, syncDefault)
		beforeTargetACL := readWindowsDirDACLSDDL(t, privateTarget)

		for _, bad := range rejectedPaths {
			if strings.TrimSpace(bad) == "" {
				continue
			}
			t.Setenv("AGY_FAMILY_USAGE_DATA", bad)
			if _, err := layout(); !errors.Is(err, invalidStorage) {
				t.Fatalf("expected layout() to reject AGY_FAMILY_USAGE_DATA=%q with invalidStorage, got %v", bad, err)
			}
		}

		if after := readWindowsDirDACLSDDL(t, syncDefault); after != beforeSyncACL {
			t.Fatalf("rejected OneDrive dir ACL was modified: before=%q after=%q", beforeSyncACL, after)
		}
		if after := readWindowsDirDACLSDDL(t, privateTarget); after != beforeTargetACL {
			t.Fatalf("junction target dir ACL was modified: before=%q after=%q", beforeTargetACL, after)
		}
	})

	// 3. Reject existing directory owned by a different SID.
	t.Run("rejects directory owned by another SID", func(t *testing.T) {
		foreignDir := filepath.Join(privateBase, "foreign-owned")
		if err := os.Mkdir(foreignDir, 0700); err != nil {
			t.Fatal(err)
		}
		systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			t.Fatalf("CreateWellKnownSid failed: %v", err)
		}
		origOwnerFn := fileOwnerSIDFunc
		origACL := dataDirACL
		t.Cleanup(func() {
			fileOwnerSIDFunc = origOwnerFn
			dataDirACL = origACL
		})
		fileOwnerSIDFunc = func(string) (*windows.SID, error) {
			return systemSID.Copy()
		}
		aclCalled := false
		dataDirACL = func(string) error {
			aclCalled = true
			return nil
		}

		t.Setenv("AGY_FAMILY_USAGE_DATA", foreignDir)
		if _, err := layout(); !errors.Is(err, invalidStorage) {
			t.Fatalf("expected layout() to reject foreign-owned dir, got %v", err)
		}
		if err := ensureDataDir(foreignDir); !errors.Is(err, invalidStorage) {
			t.Fatalf("expected ensureDataDir() to reject foreign-owned dir, got %v", err)
		}
		if aclCalled {
			t.Fatal("dataDirACL must not be invoked on foreign-owned directory")
		}
	})

	// 4. Direct paths{data: ...} calls to ensureDataDir, save, and openLockHandle
	// must block dangerous paths and reparse points without calling dataDirACL.
	t.Run("direct ensureDataDir save and openLockHandle block dangerous paths without calling dataDirACL", func(t *testing.T) {
		stubAuthenticatedSealer(t)
		origACL := dataDirACL
		t.Cleanup(func() { dataDirACL = origACL })

		aclCalls := 0
		dataDirACL = func(string) error {
			aclCalls++
			return nil
		}

		targetDir := filepath.Join(privateBase, "direct-junction-target")
		if err := os.Mkdir(targetDir, 0700); err != nil {
			t.Fatal(err)
		}
		junctionDir := filepath.Join(privateBase, "direct-junction")
		createWindowsJunction(t, junctionDir, targetDir)

		cloudRoot := filepath.Join(privateBase, "DirectSyncRoot")
		cloudExistingSubdir := filepath.Join(cloudRoot, "existing-subdir")
		if err := os.MkdirAll(cloudExistingSubdir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OneDrive", cloudRoot)
		directJunctionToCloud := filepath.Join(privateBase, "direct-junction-to-cloud")
		createWindowsJunction(t, directJunctionToCloud, cloudRoot)

		driveRoot := filepath.VolumeName(privateBase) + `\`
		blockedDirect := []string{
			`relative\dir`,
			`\\server\share\dir`,
			driveRoot,
			realHome,
			os.Getenv("APPDATA"),
			os.Getenv("LOCALAPPDATA"),
			os.Getenv("SystemRoot"),
			filepath.Join(os.Getenv("SystemRoot"), "Temp"),
			os.Getenv("ProgramData"),
			os.Getenv("PUBLIC"),
			filepath.Join(os.Getenv("PUBLIC"), "agy-sub"),
			os.Getenv("TEMP"),
			filepath.Join(privateBase, "OneDrive", "agy-sub"),
			junctionDir,
			filepath.Join(directJunctionToCloud, "existing-subdir"),
			filepath.Join(directJunctionToCloud, "existing-subdir", "new-child"),
		}

		for _, bad := range blockedDirect {
			if strings.TrimSpace(bad) == "" {
				continue
			}
			dirs := paths{data: bad}
			if err := ensureDataDir(bad); !errors.Is(err, invalidStorage) {
				t.Fatalf("ensureDataDir(%q) = %v, want invalidStorage", bad, err)
			}
			if err := dirs.save(stateFile, stateData{LastState: "sent"}); !errors.Is(err, invalidStorage) {
				t.Fatalf("save() on %q = %v, want invalidStorage", bad, err)
			}
			if handle, err := dirs.openLockHandle(syncLockFile); !errors.Is(err, invalidStorage) || handle != 0 {
				if handle != 0 {
					closeLock(handle)
				}
				t.Fatalf("openLockHandle() on %q = (%v, %v), want (0, invalidStorage)", bad, handle, err)
			}
		}
		if aclCalls != 0 {
			t.Fatalf("dataDirACL was called %d times on blocked paths, want 0", aclCalls)
		}
	})

	// 5. Reject paths whose final resolved path is UNC or cannot be resolved.
	t.Run("rejects UNC or unresolvable final paths fail-closed", func(t *testing.T) {
		existingDir := filepath.Join(privateBase, "unc-resolved-existing")
		if err := os.Mkdir(existingDir, 0700); err != nil {
			t.Fatal(err)
		}
		origResolve := resolveFinalPathFunc
		origACL := dataDirACL
		t.Cleanup(func() {
			resolveFinalPathFunc = origResolve
			dataDirACL = origACL
		})

		aclCalled := false
		dataDirACL = func(string) error {
			aclCalled = true
			return nil
		}

		for _, tc := range []struct {
			name string
			fn   func(string) (string, error)
		}{
			{
				name: "UNC final path",
				fn:   func(string) (string, error) { return `\\server\share\agy-data`, nil },
			},
			{
				name: "resolution error",
				fn:   func(string) (string, error) { return "", invalidStorage },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resolveFinalPathFunc = tc.fn
				for _, target := range []string{existingDir, filepath.Join(existingDir, "new-child")} {
					t.Setenv("AGY_FAMILY_USAGE_DATA", target)
					if _, err := layout(); !errors.Is(err, invalidStorage) {
						t.Fatalf("layout() on %q = %v, want invalidStorage", target, err)
					}
					if err := ensureDataDir(target); !errors.Is(err, invalidStorage) {
						t.Fatalf("ensureDataDir(%q) = %v, want invalidStorage", target, err)
					}
				}
			})
		}
		if aclCalled {
			t.Fatal("dataDirACL must not be invoked when final path resolution fails or points to UNC")
		}
	})
}
