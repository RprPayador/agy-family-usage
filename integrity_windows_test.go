package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
	"golang.org/x/sys/windows"
)

func seedSignedPluginDir(t *testing.T, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"agy-usage.exe":   "official-signed-binary-" + ver,
		"hooks.json":      `{"agy-family-usage":{"SessionStart":[]}}`,
		"mcp_config.json": `{"mcpServers":{}}`,
		"plugin.json":     `{"name":"agy-usage","version":"` + ver + `"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := familyupdate.SignManifest(dir, clientKind, ver, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestIntegrityValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	dir := seedSignedPluginDir(t, "0.4.6", priv)
	exe := filepath.Join(dir, "agy-usage.exe")

	// 1. Valid signed install passes and populates all headers.
	rep := assessIntegrityAt(exe, dir, "", "0.4.6", pubHex)
	if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
		t.Fatalf("expected valid integrity, got %+v", rep)
	}
	hdrs := rep.headers()
	if hdrs[hdrClientVersion] != "0.4.6" || len(hdrs[hdrClientHash]) != 64 || len(hdrs[hdrClientManifestHash]) != 64 || len(hdrs[hdrClientManifestSig]) != 128 {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}

	// 2. Tampering hooks.json on disk is caught immediately.
	if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	tamperedHooks := assessIntegrityAt(exe, dir, "", "0.4.6", pubHex)
	if tamperedHooks.ManifestOK || !slices.Contains(tamperedHooks.ManifestIssues, "hooks.json") {
		t.Fatalf("expected hooks.json tamper detection, got %+v", tamperedHooks)
	}

	// 3. Mismatched binary hash is caught immediately.
	dir2 := seedSignedPluginDir(t, "0.4.6", priv)
	otherExe := filepath.Join(t.TempDir(), "custom-agy-usage.exe")
	if err := os.WriteFile(otherExe, []byte("custom-modified-binary"), 0600); err != nil {
		t.Fatal(err)
	}
	mismatch := assessIntegrityAt(otherExe, dir2, "", "0.4.6", pubHex)
	if mismatch.ManifestOK || !slices.Contains(mismatch.ManifestIssues, "agy-usage.exe") {
		t.Fatalf("expected binary mismatch detection, got %+v", mismatch)
	}

	// 4. Staged auto-update binary (0.4.7) running from plugin-updates/ verifies via signed Release + plugin-root manifest.
	dataDir := t.TempDir()
	updDir := filepath.Join(dataDir, "plugin-updates")
	if err := os.MkdirAll(updDir, 0700); err != nil {
		t.Fatal(err)
	}
	stagedPayload := []byte("official-signed-binary-0.4.7")
	stagedPath := filepath.Join(updDir, "agy-0.4.7.exe")
	if err := os.WriteFile(stagedPath, stagedPayload, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := familyupdate.Describe(clientKind, "0.4.7", f, priv)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	relRaw, _ := json.Marshal(rel)
	if err := os.WriteFile(filepath.Join(updDir, "agy.json"), relRaw, 0600); err != nil {
		t.Fatal(err)
	}
	staged := assessIntegrityAt(stagedPath, dir2, dataDir, "0.4.7", pubHex)
	if !staged.ManifestOK || staged.ManifestSig != rel.Signature || staged.BinaryHash != rel.SHA256 {
		t.Fatalf("expected staged update verification to pass, got %+v", staged)
	}

	// 5. Legacy 0.4.5 -> 0.4.6 auto-update (no AGY_USAGE_PLUGIN_ROOT, no manifest.json in plugin-updates/)
	// verifies cleanly via the Ed25519-signed Release descriptor.
	legacyUpgraded := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if !legacyUpgraded.ManifestOK || legacyUpgraded.ManifestSig != rel.Signature || legacyUpgraded.BinaryHash != rel.SHA256 {
		t.Fatalf("expected legacy auto-upgrade verification to pass, got %+v", legacyUpgraded)
	}
}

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

func TestLayeredFileLocksExclusiveSharedTimeoutAndCancel(t *testing.T) {
	dirs := testPaths(t)

	// 1. tryLockNamed is non-blocking.
	unlockWatch, err := dirs.tryLockNamed(watchLockFile)
	if err != nil {
		t.Fatalf("initial tryLockNamed failed: %v", err)
	}
	if _, err := dirs.tryLockNamed(watchLockFile); !errors.Is(err, errLockTimeout) {
		t.Fatalf("second tryLockNamed should fail immediately with errLockTimeout, got %v", err)
	}
	unlockWatch()

	// 2. Multiple shared locks succeed concurrently.
	u1, err := dirs.lockShared(context.Background(), desktopEvidenceLockFile, time.Second)
	if err != nil {
		t.Fatalf("first lockShared failed: %v", err)
	}
	u2, err := dirs.lockShared(context.Background(), desktopEvidenceLockFile, time.Second)
	if err != nil {
		u1()
		t.Fatalf("second concurrent lockShared failed: %v", err)
	}

	// 3. Exclusive lock blocks while shared locks are held, then acquires once released.
	done := make(chan error, 1)
	go func() {
		uEx, exErr := dirs.lockExclusive(context.Background(), desktopEvidenceLockFile, 2*time.Second)
		if exErr == nil {
			uEx()
		}
		done <- exErr
	}()
	time.Sleep(30 * time.Millisecond)
	u1()
	u2()
	if err := <-done; err != nil {
		t.Fatalf("lockExclusive failed after shared locks released: %v", err)
	}

	// 4. Exclusive lock times out and respects context cancellation.
	uHeld, err := dirs.lockExclusive(context.Background(), quotaLockFile, time.Second)
	if err != nil {
		t.Fatalf("lockExclusive failed: %v", err)
	}
	defer uHeld()

	if _, err := dirs.lockExclusive(context.Background(), quotaLockFile, 25*time.Millisecond); !errors.Is(err, errLockTimeout) {
		t.Fatalf("expected errLockTimeout, got %v", err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dirs.lockExclusive(cancelCtx, quotaLockFile, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestStopWithConsentPreventsPostStopWriteBack(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-time.Minute), "resp-stop-race-000001"))

	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)
	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dirs.roaming, "Antigravity")
	guard := func() error { return dirs.guard(member, account, time.Now()) }
	if err := dirs.recordDesktopAtGuarded(context.Background(), root, guard, account, "conv-stop", 1, 1, "PreInvocation", now); err != nil {
		t.Fatalf("PreInvocation failed: %v", err)
	}

	// Execute stopWithConsent(true): must remove all state files and keep lock files.
	if st := dirs.stopWithConsent(true); st.State != "off" {
		t.Fatalf("stopWithConsent failed: %+v", st)
	}
	for _, stateName := range []string{authorizationFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile} {
		if _, err := os.Stat(filepath.Join(dirs.data, stateName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file %s still exists after stop: %v", stateName, err)
		}
	}
	// Lock files must not be deleted by stop.
	if _, err := os.Stat(filepath.Join(dirs.data, desktopEvidenceLockFile)); err != nil {
		t.Fatalf("lock file %s should remain after stop: %v", desktopEvidenceLockFile, err)
	}

	// A stale hook attempting to write after stop must fail guard and not recreate anchors.json.
	if err := dirs.recordDesktopAtGuarded(context.Background(), root, guard, account, "conv-stop", 1, 1, "PostInvocation", now.Add(time.Second)); err == nil {
		t.Fatal("expected guarded hook write to fail after stop")
	}
	if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("anchors.json was recreated after stop: %v", err)
	}
}
