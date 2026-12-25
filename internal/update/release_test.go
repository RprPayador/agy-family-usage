package familyupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReleaseSignatureBindsClientVersionAndBytes(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const payload = "known plugin executable fixture"
	release, err := Describe("agy", "0.3.10", strings.NewReader(payload), key)
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(pub)
	if !release.Trusted("agy", "0.3.9", public) || !release.matches(strings.NewReader(payload)) {
		t.Fatal("valid release was rejected")
	}
	for _, version := range []string{"0.3.10", "0.4.0", "invalid"} {
		if release.Trusted("agy", version, public) {
			t.Fatalf("unexpected candidate for %q", version)
		}
	}
	newVersion := release
	newVersion.Version = "0.3.11"
	if newVersion.Trusted("agy", "0.3.9", public) || release.Trusted("magpie", "0.3.9", public) ||
		release.Trusted("agy", "0.3.9", strings.Repeat("0", 64)) ||
		release.matches(strings.NewReader(payload+"!")) {
		t.Fatal("accepted a release with changed metadata, key or executable")
	}
}

func TestWriteBesideWindowsRetryAndStaleTempCleanup(t *testing.T) {
	origWin := isWindowsPlatform
	origRename := renameReleaseFile
	origSleep := sleepReleaseRetry
	origNow := releaseNow
	t.Cleanup(func() {
		isWindowsPlatform = origWin
		renameReleaseFile = origRename
		sleepReleaseRetry = origSleep
		releaseNow = origNow
	})

	isWindowsPlatform = true
	sleeps := 0
	sleepReleaseRetry = func(time.Duration) { sleeps++ }
	now := time.Now()
	releaseNow = func() time.Time { return now }

	t.Run("recovers after transient sharing conflicts", func(t *testing.T) {
		dir := t.TempDir()
		sleeps = 0
		attempts := 0
		renameReleaseFile = func(oldpath, newpath string) error {
			attempts++
			if attempts <= 3 {
				if attempts%2 == 1 {
					return errWinSharingViolation
				}
				return errWinAccessDenied
			}
			return os.Rename(oldpath, newpath)
		}
		if err := writeBeside(dir, "agy.json", []byte(`{"version":"1.0.0"}`)); err != nil {
			t.Fatalf("writeBeside failed after transient conflicts: %v", err)
		}
		if attempts != 4 || sleeps != 3 {
			t.Fatalf("unexpected retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
		got, err := os.ReadFile(filepath.Join(dir, "agy.json"))
		if err != nil || string(got) != `{"version":"1.0.0"}` {
			t.Fatalf("unexpected target content: err=%v data=%q", err, string(got))
		}
	})

	t.Run("exhausted retries fail cleanly and remove temp file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "agy.json")
		if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		sleeps = 0
		attempts := 0
		renameReleaseFile = func(oldpath, newpath string) error {
			attempts++
			return errWinSharingViolation
		}
		err := writeBeside(dir, "agy.json", []byte("replacement"))
		if !errors.Is(err, errWinSharingViolation) {
			t.Fatalf("expected sharing violation, got %v", err)
		}
		if attempts != renameRetryTries+1 || sleeps != renameRetryTries {
			t.Fatalf("unexpected exhausted retry counts: attempts=%d sleeps=%d", attempts, sleeps)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || string(got) != "original" {
			t.Fatalf("original file corrupted after failed rename: err=%v data=%q", readErr, string(got))
		}
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".plugin-release-") {
				t.Fatalf("leaked temp file after failed rename: %s", entry.Name())
			}
		}
	})

	t.Run("removes only stale .plugin-release-* temps", func(t *testing.T) {
		dir := t.TempDir()
		renameReleaseFile = os.Rename
		stale := filepath.Join(dir, ".plugin-release-stale")
		fresh := filepath.Join(dir, ".plugin-release-fresh")
		other := filepath.Join(dir, ".other-temp-file")
		for _, p := range []string{stale, fresh, other} {
			if err := os.WriteFile(p, []byte("tmp"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		oldTime := now.Add(-15 * time.Minute)
		freshTime := now.Add(-2 * time.Minute)
		if err := os.Chtimes(stale, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(fresh, freshTime, freshTime); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(other, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		if err := writeBeside(dir, "agy.json", []byte("ok")); err != nil {
			t.Fatalf("writeBeside failed: %v", err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale temp file was not removed: %v", err)
		}
		if _, err := os.Stat(fresh); err != nil {
			t.Fatalf("fresh temp file should be preserved: %v", err)
		}
		if _, err := os.Stat(other); err != nil {
			t.Fatalf("unrelated file should be preserved: %v", err)
		}
	})

	t.Run("removes stale .plugin-release-* temps even when rename fails", func(t *testing.T) {
		dir := t.TempDir()
		stale := filepath.Join(dir, ".plugin-release-stale-fail")
		fresh := filepath.Join(dir, ".plugin-release-fresh-fail")
		for _, p := range []string{stale, fresh} {
			if err := os.WriteFile(p, []byte("tmp"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Chtimes(stale, now.Add(-15*time.Minute), now.Add(-15*time.Minute))
		_ = os.Chtimes(fresh, now.Add(-2*time.Minute), now.Add(-2*time.Minute))

		renameReleaseFile = func(oldpath, newpath string) error { return errWinSharingViolation }
		if err := writeBeside(dir, "agy.json", []byte("fail")); !errors.Is(err, errWinSharingViolation) {
			t.Fatalf("expected sharing violation, got %v", err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale temp file was not removed on failure path: %v", err)
		}
		if _, err := os.Stat(fresh); err != nil {
			t.Fatalf("fresh temp file should be preserved on failure path: %v", err)
		}
	})
}
