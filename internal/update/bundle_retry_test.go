package familyupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildSignedZipFixture(t *testing.T, ver string, exeData []byte, priv ed25519.PrivateKey, mutate func(map[string][]byte)) (Release, []byte) {
	t.Helper()
	stage := t.TempDir()
	platform := PlatformID()
	exeName := BinaryNameForPlatform(platform)
	files := map[string][]byte{
		exeName:           exeData,
		"hooks.json":      []byte(`{"agy-family-usage":{"SessionStart":[]}}`),
		"mcp_config.json": []byte(`{"mcpServers":{}}`),
		"plugin.json":     []byte(`{"name":"agy-usage","version":"` + ver + `"}`),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(stage, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := SignManifestFor(stage, "agy", ver, platform, priv)
	if err != nil {
		t.Fatal(err)
	}
	mRaw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = mRaw
	if mutate != nil {
		mutate(files)
	}
	rel, err := DescribeFor(platform, "agy", ver, bytes.NewReader(exeData), priv)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return rel, buf.Bytes()
}

func bundleTestExecutable(t *testing.T, ver string) []byte {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Setenv("FAMILY_TEST_HELPER", "1")
		t.Setenv("FAMILY_TEST_REPORT_VERSION", ver)
		path, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	return []byte("#!/bin/sh\nif [ \"$1\" = \"--update-version\" ]; then\n  echo " + ver + "\n  exit 0\nfi\nexit 0\n")
}

func seedBundlePluginRoot(t *testing.T, exeName string, includeMCP bool) string {
	t.Helper()
	pluginRoot := t.TempDir()
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		exeName:       {data: []byte("old-exe-binary"), mode: 0755},
		"plugin.json": {data: []byte(`{"name":"agy-usage","version":"0.4.15"}`), mode: 0644},
		"hooks.json":  {data: []byte(`{"old":"hooks"}`), mode: 0644},
	}
	if includeMCP {
		files["mcp_config.json"] = struct {
			data []byte
			mode os.FileMode
		}{data: []byte(`{"old":"mcp"}`), mode: 0644}
	}
	for name, spec := range files {
		if err := os.WriteFile(filepath.Join(pluginRoot, name), spec.data, spec.mode); err != nil {
			t.Fatal(err)
		}
	}
	return pluginRoot
}

func TestInstallBundleWindowsRenameRetryAndAtomicRollback(t *testing.T) {
	origWin := isWindowsPlatform
	origRename := renameReleaseFile
	origSleep := sleepReleaseRetry
	t.Cleanup(func() {
		isWindowsPlatform = origWin
		renameReleaseFile = origRename
		sleepReleaseRetry = origSleep
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	platform := PlatformID()
	exeName := BinaryNameForPlatform(platform)
	exeData := bundleTestExecutable(t, "0.4.18")
	rel, zipBytes := buildSignedZipFixture(t, "0.4.18", exeData, priv, nil)

	isWindowsPlatform = true
	sleeps := 0
	sleepReleaseRetry = func(time.Duration) { sleeps++ }

	t.Run("recovers after transient sharing conflicts on exe and metadata swaps", func(t *testing.T) {
		pluginRoot := seedBundlePluginRoot(t, exeName, true)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		sleeps = 0
		conflictsByStep := map[string]int{
			"backup-exe":  2,
			"install-exe": 2,
			"hooks.json":  2,
			"plugin.json": 1,
		}
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot {
				base := filepath.Base(newpath)
				step := base
				if strings.HasPrefix(base, exeName+".old.") {
					step = "backup-exe"
				} else if base == exeName {
					step = "install-exe"
				}
				if rem := conflictsByStep[step]; rem > 0 {
					conflictsByStep[step] = rem - 1
					if rem%2 == 0 {
						return errWinSharingViolation
					}
					return errWinAccessDenied
				}
			}
			return os.Rename(oldpath, newpath)
		}

		if err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes); err != nil {
			t.Fatalf("InstallBundle failed after transient conflicts: %v", err)
		}
		if sleeps != 7 {
			t.Fatalf("sleep count = %d, want 7", sleeps)
		}
		manifest, issues := VerifyManifestFor(pluginRoot, "agy", platform, pubHex)
		if len(issues) > 0 || manifest.Version != "0.4.18" {
			t.Fatalf("VerifyManifestFor = (%s, %v), want (0.4.18, nil)", manifest.Version, issues)
		}
		gotExe, err := os.ReadFile(filepath.Join(pluginRoot, exeName))
		if err != nil || !bytes.Equal(gotExe, exeData) {
			t.Fatalf("exe not updated: err=%v len=%d", err, len(gotExe))
		}
	})

	t.Run("exhausted metadata retries trigger atomic rollback and restore original files", func(t *testing.T) {
		pluginRoot := seedBundlePluginRoot(t, exeName, false)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		sleeps = 0
		atomicRestoredHooks := false
		pluginAttempts := 0
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot {
				base := filepath.Base(newpath)
				if base == "plugin.json" && strings.HasPrefix(filepath.Base(filepath.Dir(oldpath)), ".agy-stage-") {
					pluginAttempts++
					return errWinSharingViolation
				}
				if base == "hooks.json" && strings.HasPrefix(filepath.Base(oldpath), ".plugin-release-") {
					atomicRestoredHooks = true
				}
			}
			return os.Rename(oldpath, newpath)
		}

		err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes)
		if !IsRootUnwritable(err) {
			t.Fatalf("err = %v, want IsRootUnwritable", err)
		}
		if !errors.Is(err, errWinSharingViolation) {
			t.Fatalf("err = %v, want wrapped errWinSharingViolation", err)
		}
		if pluginAttempts != renameRetryTries+1 || sleeps != renameRetryTries {
			t.Fatalf("pluginAttempts=%d sleeps=%d, want %d and %d", pluginAttempts, sleeps, renameRetryTries+1, renameRetryTries)
		}
		if !atomicRestoredHooks {
			t.Fatalf("expected hooks.json rollback to use writeBesideMode (.plugin-release-* temp rename)")
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, "hooks.json")); readErr != nil || string(got) != `{"old":"hooks"}` {
			t.Fatalf("hooks.json after rollback = (%q, %v), want original", got, readErr)
		}
		if _, statErr := os.Stat(filepath.Join(pluginRoot, "mcp_config.json")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("newly added mcp_config.json should be removed on rollback, statErr=%v", statErr)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, "plugin.json")); readErr != nil || string(got) != `{"name":"agy-usage","version":"0.4.15"}` {
			t.Fatalf("plugin.json after rollback = (%q, %v), want original", got, readErr)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, exeName)); readErr != nil || string(got) != "old-exe-binary" {
			t.Fatalf("exe after rollback = (%q, %v), want old-exe-binary", got, readErr)
		}
	})

	t.Run("exe install failure retries rollback restore and reports rollback failure if exhausted", func(t *testing.T) {
		pluginRoot := seedBundlePluginRoot(t, exeName, true)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		restoreFailures := 2
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot && filepath.Base(newpath) == exeName {
				if strings.HasPrefix(filepath.Base(filepath.Dir(oldpath)), ".agy-stage-") {
					return errWinSharingViolation
				}
				if strings.HasPrefix(filepath.Base(oldpath), exeName+".old.") && restoreFailures > 0 {
					restoreFailures--
					return errWinLockViolation
				}
			}
			return os.Rename(oldpath, newpath)
		}

		err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes)
		if !IsRootUnwritable(err) || !errors.Is(err, errWinSharingViolation) {
			t.Fatalf("err = %v, want IsRootUnwritable + errWinSharingViolation", err)
		}
		if strings.Contains(err.Error(), "rollback failed") {
			t.Fatalf("unexpected rollback failure when restore succeeded after retry: %v", err)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, exeName)); readErr != nil || string(got) != "old-exe-binary" {
			t.Fatalf("exe after rollback = (%q, %v), want old-exe-binary", got, readErr)
		}

		// Now exhaust rollback restore as well.
		pluginRoot2 := seedBundlePluginRoot(t, exeName, true)
		engine2 := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot2 && filepath.Base(newpath) == exeName {
				if strings.HasPrefix(filepath.Base(filepath.Dir(oldpath)), ".agy-stage-") {
					return errWinSharingViolation
				}
				if strings.HasPrefix(filepath.Base(oldpath), exeName+".old.") {
					return errWinLockViolation
				}
			}
			return os.Rename(oldpath, newpath)
		}
		err = engine2.InstallBundle(context.Background(), pluginRoot2, rel, zipBytes)
		if !IsRootUnwritable(err) || !errors.Is(err, errWinSharingViolation) || !errors.Is(err, errWinLockViolation) {
			t.Fatalf("err = %v, want IsRootUnwritable + errWinSharingViolation + errWinLockViolation", err)
		}
		if !strings.Contains(err.Error(), "rollback failed") {
			t.Fatalf("err = %v, want rollback failed detail", err)
		}
	})

	t.Run("rollback recovers after transient sharing conflicts", func(t *testing.T) {
		pluginRoot := seedBundlePluginRoot(t, exeName, true)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		rollbackConflicts := map[string]int{
			"hooks-restore": 2,
			"move-failed":   1,
			"exe-restore":   2,
		}
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot {
				base := filepath.Base(newpath)
				if base == "plugin.json" && strings.HasPrefix(filepath.Base(filepath.Dir(oldpath)), ".agy-stage-") {
					return errWinSharingViolation
				}
				if base == "hooks.json" && strings.HasPrefix(filepath.Base(oldpath), ".plugin-release-") {
					if rem := rollbackConflicts["hooks-restore"]; rem > 0 {
						rollbackConflicts["hooks-restore"] = rem - 1
						return errWinAccessDenied
					}
				}
				if strings.HasPrefix(base, exeName+".rollback.") {
					if rem := rollbackConflicts["move-failed"]; rem > 0 {
						rollbackConflicts["move-failed"] = rem - 1
						return errWinSharingViolation
					}
				}
				if base == exeName && strings.HasPrefix(filepath.Base(oldpath), exeName+".old.") {
					if rem := rollbackConflicts["exe-restore"]; rem > 0 {
						rollbackConflicts["exe-restore"] = rem - 1
						return errWinLockViolation
					}
				}
			}
			return os.Rename(oldpath, newpath)
		}

		err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes)
		if !IsRootUnwritable(err) || !errors.Is(err, errWinSharingViolation) {
			t.Fatalf("err = %v, want IsRootUnwritable + errWinSharingViolation", err)
		}
		if strings.Contains(err.Error(), "rollback failed") {
			t.Fatalf("unexpected rollback failure after transient conflicts recovered: %v", err)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, "hooks.json")); readErr != nil || string(got) != `{"old":"hooks"}` {
			t.Fatalf("hooks.json = (%q, %v), want original", got, readErr)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, exeName)); readErr != nil || string(got) != "old-exe-binary" {
			t.Fatalf("exe = (%q, %v), want old-exe-binary", got, readErr)
		}
	})

	t.Run("rollback exhausted conflicts propagate errRootUnwritable and rollback errors", func(t *testing.T) {
		pluginRoot := seedBundlePluginRoot(t, exeName, true)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		renameReleaseFile = func(oldpath, newpath string) error {
			if filepath.Dir(newpath) == pluginRoot {
				base := filepath.Base(newpath)
				if base == "plugin.json" && strings.HasPrefix(filepath.Base(filepath.Dir(oldpath)), ".agy-stage-") {
					return errWinSharingViolation
				}
				if base == "hooks.json" && strings.HasPrefix(filepath.Base(oldpath), ".plugin-release-") {
					return errWinLockViolation
				}
				if base == exeName && strings.HasPrefix(filepath.Base(oldpath), exeName+".old.") {
					return errWinAccessDenied
				}
			}
			return os.Rename(oldpath, newpath)
		}

		err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes)
		if !IsRootUnwritable(err) {
			t.Fatalf("err = %v, want IsRootUnwritable", err)
		}
		if !errors.Is(err, errWinSharingViolation) || !errors.Is(err, errWinLockViolation) || !errors.Is(err, errWinAccessDenied) {
			t.Fatalf("err = %v, want wrapped primary and rollback errors", err)
		}
		if !strings.Contains(err.Error(), "rollback failed") {
			t.Fatalf("err = %v, want rollback failed detail", err)
		}
		// Best-effort rollback still restored mcp_config.json even though hooks.json and exe restore failed.
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, "mcp_config.json")); readErr != nil || string(got) != `{"old":"mcp"}` {
			t.Fatalf("mcp_config.json = (%q, %v), want original after best-effort rollback", got, readErr)
		}
	})

	t.Run("backup read failure triggers rollback without deleting original file", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 read-failure test requires non-root unix")
		}
		pluginRoot := seedBundlePluginRoot(t, exeName, true)
		engine := Engine{Data: t.TempDir(), Client: "agy", Version: "0.4.15", Key: pubHex}
		renameReleaseFile = os.Rename

		mcpPath := filepath.Join(pluginRoot, "mcp_config.json")
		if err := os.Chmod(mcpPath, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(mcpPath, 0644) })

		err := engine.InstallBundle(context.Background(), pluginRoot, rel, zipBytes)
		if !IsRootUnwritable(err) {
			t.Fatalf("err = %v, want IsRootUnwritable", err)
		}
		if !strings.Contains(err.Error(), "backup mcp_config.json") {
			t.Fatalf("err = %v, want backup mcp_config.json error", err)
		}
		if err := os.Chmod(mcpPath, 0644); err != nil {
			t.Fatal(err)
		}
		if got, readErr := os.ReadFile(mcpPath); readErr != nil || string(got) != `{"old":"mcp"}` {
			t.Fatalf("unreadable original mcp_config.json was modified or deleted: (%q, %v)", got, readErr)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, "hooks.json")); readErr != nil || string(got) != `{"old":"hooks"}` {
			t.Fatalf("hooks.json not rolled back: (%q, %v)", got, readErr)
		}
		if got, readErr := os.ReadFile(filepath.Join(pluginRoot, exeName)); readErr != nil || string(got) != "old-exe-binary" {
			t.Fatalf("exe not rolled back: (%q, %v)", got, readErr)
		}
	})
}
