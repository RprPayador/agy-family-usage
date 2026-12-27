package main

import (
	"bytes"
	"encoding/json"
	"errors"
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
