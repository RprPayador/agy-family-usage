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
	"testing"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func seedSignedPluginDirAt(t *testing.T, dir, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exeName := familyupdate.BinaryName()
	files := map[string]string{
		exeName:           "official-signed-binary-" + ver,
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

func seedSignedPluginDir(t *testing.T, ver string, priv ed25519.PrivateKey) string {
	t.Helper()
	return seedSignedPluginDirAt(t, t.TempDir(), ver, priv)
}

func seedStagedRelease(t *testing.T, updDir, ver string, priv ed25519.PrivateKey) (string, familyupdate.Release) {
	t.Helper()
	if err := os.MkdirAll(updDir, 0700); err != nil {
		t.Fatal(err)
	}
	ext := familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID())
	stagedPayload := []byte("official-signed-binary-" + ver)
	stagedPath := filepath.Join(updDir, "agy-"+ver+ext)
	if err := os.WriteFile(stagedPath, stagedPayload, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := familyupdate.Describe(clientKind, ver, f, priv)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	relRaw, _ := json.Marshal(rel)
	if err := os.WriteFile(filepath.Join(updDir, "agy.json"), relRaw, 0600); err != nil {
		t.Fatal(err)
	}
	return stagedPath, rel
}

func TestIntegrityValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()
	ext := familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID())

	// Isolate HOME/USERPROFILE so defaultPluginRoot lookups never touch host files.
	isolatedHome := t.TempDir()
	t.Setenv("HOME", isolatedHome)
	t.Setenv("USERPROFILE", isolatedHome)

	dir := seedSignedPluginDir(t, "0.4.6", priv)
	exe := filepath.Join(dir, exeName)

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
	otherExe := filepath.Join(t.TempDir(), "custom-"+exeName)
	if err := os.WriteFile(otherExe, []byte("custom-modified-binary"), 0600); err != nil {
		t.Fatal(err)
	}
	mismatch := assessIntegrityAt(otherExe, dir2, "", "0.4.6", pubHex)
	if mismatch.ManifestOK || !slices.Contains(mismatch.ManifestIssues, exeName) {
		t.Fatalf("expected binary mismatch detection, got %+v", mismatch)
	}

	// 4. Staged auto-update binary (0.4.7) running from plugin-updates/ verifies via signed Release + plugin-root manifest.
	dataDir := t.TempDir()
	updDir := filepath.Join(dataDir, "plugin-updates")
	stagedPath, rel := seedStagedRelease(t, updDir, "0.4.7", priv)
	staged := assessIntegrityAt(stagedPath, dir2, dataDir, "0.4.7", pubHex)
	if !staged.ManifestOK || staged.ManifestSig != rel.Signature || staged.BinaryHash != rel.SHA256 {
		t.Fatalf("expected staged update verification to pass, got %+v", staged)
	}

	// 5. Direct execution from plugin-updates/ (pluginRoot == updatesDir) MUST NOT skip manifest verification.
	// Without a valid manifest at ~/.gemini/config/plugins/agy-usage, it must fail.
	directMissing := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if directMissing.ManifestOK || !slices.Contains(directMissing.ManifestIssues, "manifest.json") {
		t.Fatalf("expected missing real plugin manifest to fail, got %+v", directMissing)
	}

	// Once ~/.gemini/config/plugins/agy-usage has a valid signed manifest, direct execution verifies it and passes.
	realPluginRoot := filepath.Join(isolatedHome, ".gemini", "config", "plugins", "agy-usage")
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.6", priv)
	directValid := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if !directValid.ManifestOK || directValid.ManifestSig != rel.Signature || directValid.BinaryHash != rel.SHA256 {
		t.Fatalf("expected direct staged execution with valid real plugin root to pass, got %+v", directValid)
	}

	// Tampering hooks.json in ~/.gemini/config/plugins/agy-usage must be caught even when pluginRoot == updatesDir.
	if err := os.WriteFile(filepath.Join(realPluginRoot, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	directTampered := assessIntegrityAt(stagedPath, updDir, dataDir, "0.4.7", pubHex)
	if directTampered.ManifestOK || !slices.Contains(directTampered.ManifestIssues, "hooks.json") {
		t.Fatalf("expected direct staged execution to catch tampered hooks.json, got %+v", directTampered)
	}

	// 6. Per-version descriptor keeps running older staged binary verified even after agy.json advances to newer version.
	oldBinPath := filepath.Join(updDir, "agy-0.4.16-placeholder"+ext)
	if err := os.WriteFile(oldBinPath, []byte("official-signed-binary-0.4.16"), 0600); err != nil {
		t.Fatal(err)
	}
	fOld, _ := os.Open(oldBinPath)
	relOld, err := familyupdate.Describe(clientKind, "0.4.16", fOld, priv)
	fOld.Close()
	if err != nil {
		t.Fatal(err)
	}
	perVerName := clientKind + "-0.4.16-" + relOld.SHA256[:16] + ".json"
	perVerBin := filepath.Join(updDir, clientKind+"-0.4.16-"+relOld.SHA256[:16]+ext)
	if err := os.Rename(oldBinPath, perVerBin); err != nil {
		t.Fatal(err)
	}
	relOldRaw, _ := json.Marshal(relOld)
	if err := os.WriteFile(filepath.Join(updDir, perVerName), relOldRaw, 0600); err != nil {
		t.Fatal(err)
	}
	// agy.json already points to 0.4.7 (or any newer release), NOT 0.4.16!
	oldStaged := assessIntegrityAt(perVerBin, dir2, dataDir, "0.4.16", pubHex)
	if !oldStaged.ManifestOK || oldStaged.ManifestSig != relOld.Signature || oldStaged.BinaryHash != relOld.SHA256 {
		t.Fatalf("expected per-version descriptor to verify 0.4.16 despite agy.json pointing elsewhere, got %+v", oldStaged)
	}

	// 7. Without matching per-version descriptor, a staged binary MUST NOT borrow another release's agy.json signature.
	if err := os.Remove(filepath.Join(updDir, perVerName)); err != nil {
		t.Fatal(err)
	}
	noBorrow := assessIntegrityAt(perVerBin, dir2, dataDir, "0.4.16", pubHex)
	if noBorrow.ManifestOK || noBorrow.ManifestSig != "" {
		t.Fatalf("expected mismatched agy.json signature NOT to be borrowed, got %+v", noBorrow)
	}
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
	guard := func(d paths) error { return d.guard(member, account, time.Now()) }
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

func TestStopAndJoinHistoryRefuseLocklessDeletionWhenLocked(t *testing.T) {
	origTimeout := stateLockTimeout
	stateLockTimeout = 40 * time.Millisecond
	t.Cleanup(func() { stateLockTimeout = origTimeout })

	stateFiles := []string{
		authorizationFile,
		stateFile,
		anchorFile,
		verifiedCallsFile,
		historyFile,
		quotaCacheFile,
		personalFile,
		personalViewFile,
	}

	// 1. stopWithConsent must refuse deletion and return busy when any layered lock is held.
	for _, lockName := range []string{desktopEvidenceLockFile, verifiedCallsLockFile, quotaLockFile, personalViewLockFile} {
		t.Run("stop-blocked-by-"+lockName, func(t *testing.T) {
			dirs := testPaths(t)
			if err := os.MkdirAll(dirs.data, 0700); err != nil {
				t.Fatal(err)
			}
			for _, name := range stateFiles {
				if err := os.WriteFile(filepath.Join(dirs.data, name), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			unlockHeld, err := dirs.lockExclusive(context.Background(), lockName, time.Second)
			if err != nil {
				t.Fatalf("failed to hold %s: %v", lockName, err)
			}
			defer unlockHeld()

			st := dirs.stopWithConsent(true)
			if st.State != "busy" {
				t.Fatalf("expected busy when %s is held, got %+v", lockName, st)
			}
			for _, name := range stateFiles {
				if _, statErr := os.Stat(filepath.Join(dirs.data, name)); statErr != nil {
					t.Fatalf("file %s was deleted despite %s lock failure: %v", name, lockName, statErr)
				}
			}
			// Verify earlier locks (e.g. sync.lock) were released on failure.
			uSync, syncErr := dirs.lockExclusive(context.Background(), syncLockFile, 100*time.Millisecond)
			if syncErr != nil {
				t.Fatalf("sync.lock leaked after failed stop: %v", syncErr)
			}
			uSync()
		})
	}

	// 2. joinHistory must refuse deletion and return busy when personal-view.lock or verified-calls.lock is held.
	for _, lockName := range []string{verifiedCallsLockFile, personalViewLockFile} {
		t.Run("joinHistory-blocked-by-"+lockName, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			if err := os.MkdirAll(dirs.data, 0700); err != nil {
				t.Fatal(err)
			}
			preserved := []string{stateFile, personalFile, verifiedCallsFile, personalViewFile}
			for _, name := range preserved {
				if err := os.WriteFile(filepath.Join(dirs.data, name), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}

			family := newFakeFamily(now)
			server := httptest.NewServer(family)
			t.Cleanup(server.Close)
			invite := server.URL + "#" + family.secret + family.permit.Code

			unlockHeld, err := dirs.lockExclusive(context.Background(), lockName, time.Second)
			if err != nil {
				t.Fatalf("failed to hold %s: %v", lockName, err)
			}
			defer unlockHeld()

			st, joinErr := dirs.joinHistory(invite, scope{CLI: true, Desktop: true}, true)
			if joinErr == nil || !errors.Is(joinErr, errLockTimeout) || st.State != "busy" {
				t.Fatalf("expected busy/errLockTimeout when %s is held, got st=%+v err=%v", lockName, st, joinErr)
			}
			for _, name := range preserved {
				if _, statErr := os.Stat(filepath.Join(dirs.data, name)); statErr != nil {
					t.Fatalf("file %s was deleted despite %s lock failure in joinHistory: %v", name, lockName, statErr)
				}
			}
			// Verify sync.lock was released on failure.
			uSync, syncErr := dirs.lockExclusive(context.Background(), syncLockFile, 100*time.Millisecond)
			if syncErr != nil {
				t.Fatalf("sync.lock leaked after failed joinHistory: %v", syncErr)
			}
			uSync()
		})
	}
}

func TestFailPreservesPendingOnStateWriteFailureAndCleansStaleTemps(t *testing.T) {
	origRename := renameFile
	origSleep := sleepRetry
	origNow := ioNow
	t.Cleanup(func() {
		renameFile = origRename
		sleepRetry = origSleep
		ioNow = origNow
	})
	sleepRetry = func(time.Duration) {}
	now := time.Now().Truncate(time.Second)
	ioNow = func() time.Time { return now }

	dirs := testPaths(t)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	pendingSnap := &snapshot{Basis: basis, At: now.UnixMilli()}
	initial := stateData{LastState: "offline", Pending: pendingSnap}
	if err := dirs.save(stateFile, initial); err != nil {
		t.Fatalf("initial save failed: %v", err)
	}

	// Plant a stale temp file and a fresh temp file to verify failure path cleans only stale temps.
	stale := filepath.Join(dirs.data, ".agy-usage-stale-fail")
	fresh := filepath.Join(dirs.data, ".agy-usage-fresh-fail")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("tmp"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Chtimes(stale, now.Add(-15*time.Minute), now.Add(-15*time.Minute))
	_ = os.Chtimes(fresh, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

	// Inject persistent rename failure.
	renameFile = func(oldpath, newpath string) error { return os.ErrPermission }

	saved := initial
	st := dirs.fail(&saved, reportStatus{State: "waiting", Pending: true}, offline, now)
	if st.State != "offline" {
		t.Fatalf("transient save failure escalated offline to %q", st.State)
	}
	if !st.Pending || saved.Pending == nil {
		t.Fatalf("transient save failure dropped Pending snapshot: st=%+v saved.Pending=%v", st, saved.Pending)
	}

	// Existing on-disk state.dat with Pending must remain intact.
	renameFile = origRename
	var onDisk stateData
	if err := dirs.load(stateFile, &onDisk); err != nil || onDisk.Pending == nil {
		t.Fatalf("on-disk Pending lost after failed save: err=%v onDisk=%+v", err, onDisk)
	}

	// Stale temp file must have been cleaned on the failure exit path, while fresh temp stays.
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale temp file was not cleaned on failure exit path: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh temp file should remain after failure exit path: %v", err)
	}
}

func TestPluginRootDirIgnoresEnvAndResolvesRealRoot(t *testing.T) {
	home := t.TempDir()
	defaultRoot := defaultPluginRoot(home)
	updatesDir := filepath.Join(t.TempDir(), "agy-family-usage", "plugin-updates")
	stagedExe := filepath.Join(updatesDir, "agy-0.4.19"+familyupdate.ReleaseExtForPlatform(familyupdate.PlatformID()))

	// 1. External AGY_USAGE_PLUGIN_ROOT MUST be ignored.
	customEnv := filepath.Join(t.TempDir(), "decoy-root")
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", customEnv)
	if got := pluginRootDirWithHome(stagedExe, home); !pathEqual(got, defaultRoot) {
		t.Fatalf("plugin-updates exe must resolve to defaultRoot %q even with AGY_USAGE_PLUGIN_ROOT set, got %q", defaultRoot, got)
	}

	// 2. Non-plugin-updates directory also ignores AGY_USAGE_PLUGIN_ROOT and returns canonical exe directory.
	customInstall := filepath.Join(t.TempDir(), "my-agy-usage")
	if err := os.MkdirAll(customInstall, 0700); err != nil {
		t.Fatal(err)
	}
	customExe := filepath.Join(customInstall, familyupdate.BinaryName())
	if got := pluginRootDirWithHome(customExe, home); !pathEqual(got, canonicalPath(customInstall)) {
		t.Fatalf("non-updates exe expected %q, got %q", canonicalPath(customInstall), got)
	}

	// 3. Running from plugin-updates/ with empty home falls back to updatesDir (which assessIntegrityAtFor rejects).
	if got := pluginRootDirWithHome(stagedExe, ""); !pathEqual(got, canonicalPath(updatesDir)) {
		t.Fatalf("empty home expected %q, got %q", canonicalPath(updatesDir), got)
	}
}

func TestCurrentIntegrityBlocksEnvBypassAndDataDirRedirection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()

	origExec := executablePath
	origVer := version
	origKey := releasePublicKey
	origOverride := integrityOverride
	t.Cleanup(func() {
		executablePath = origExec
		version = origVer
		releasePublicKey = origKey
		integrityOverride = origOverride
	})
	integrityOverride = nil
	releasePublicKey = pubHex

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	realPluginRoot := filepath.Join(home, ".gemini", "config", "plugins", "agy-usage")
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.20", priv)
	decoyPluginRoot := seedSignedPluginDir(t, "0.4.20", priv)

	defaultData := filepath.Join(t.TempDir(), "default-data")
	fakeData := filepath.Join(t.TempDir(), "fake-data")
	dirs := paths{home: home, data: fakeData, defaultData: defaultData}

	// Tamper hooks.json in real plugin directory while pointing AGY_USAGE_PLUGIN_ROOT to clean decoy.
	if err := os.WriteFile(filepath.Join(realPluginRoot, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", decoyPluginRoot)

	// 1. Standard install: currentIntegrity ignores AGY_USAGE_PLUGIN_ROOT and catches tampered hooks.json.
	version = "0.4.20"
	executablePath = func() (string, error) { return filepath.Join(realPluginRoot, exeName), nil }
	rep := currentIntegrity(dirs)
	if rep.ManifestOK || !slices.Contains(rep.ManifestIssues, "hooks.json") {
		t.Fatalf("standard install with AGY_USAGE_PLUGIN_ROOT decoy should fail on hooks.json, got %+v", rep)
	}

	// 2. Trusted plugin-updates binary: currentIntegrity still verifies real plugin dir and catches hooks.json.
	trustedStagedPath, _ := seedStagedRelease(t, filepath.Join(defaultData, "plugin-updates"), "0.4.21", priv)
	version = "0.4.21"
	executablePath = func() (string, error) { return trustedStagedPath, nil }
	repStaged := currentIntegrity(dirs)
	if repStaged.ManifestOK || !slices.Contains(repStaged.ManifestIssues, "hooks.json") {
		t.Fatalf("staged binary with tampered real hooks.json should fail, got %+v", repStaged)
	}

	// 3. Restore clean real plugin dir: trusted staged binary now passes with release:<size> header.
	seedSignedPluginDirAt(t, realPluginRoot, "0.4.20", priv)
	repStagedOK := currentIntegrity(dirs)
	if !repStagedOK.ManifestOK || len(repStagedOK.ManifestIssues) != 0 {
		t.Fatalf("expected valid staged binary with clean real plugin dir to pass, got %+v", repStagedOK)
	}

	// 4. Redirected AGY_FAMILY_USAGE_DATA: binary in fakeData/plugin-updates MUST NOT enter trusted update branch.
	fakeStagedPath, _ := seedStagedRelease(t, filepath.Join(fakeData, "plugin-updates"), "0.4.21", priv)
	executablePath = func() (string, error) { return fakeStagedPath, nil }
	repFakeData := currentIntegrity(dirs)
	if repFakeData.ManifestOK {
		t.Fatalf("binary in AGY_FAMILY_USAGE_DATA fake plugin-updates must NOT pass integrity, got %+v", repFakeData)
	}
}

func TestIntegritySymlinkedPluginDir(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	exeName := familyupdate.BinaryName()

	realDir := seedSignedPluginDir(t, "0.4.20", priv)
	linkDir := filepath.Join(t.TempDir(), "symlink-plugin")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unavailable in test environment: %v", err)
	}

	// Running via symlinked directory resolves cleanly and passes.
	linkExe := filepath.Join(linkDir, exeName)
	rep := assessIntegrityAt(linkExe, linkDir, "", "0.4.20", pubHex)
	if !rep.ManifestOK || len(rep.ManifestIssues) != 0 {
		t.Fatalf("expected symlinked valid plugin dir to pass, got %+v", rep)
	}

	// Tampering hooks.json through realDir is detected via symlinked path too.
	if err := os.WriteFile(filepath.Join(realDir, "hooks.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	tampered := assessIntegrityAt(linkExe, linkDir, "", "0.4.20", pubHex)
	if tampered.ManifestOK || !slices.Contains(tampered.ManifestIssues, "hooks.json") {
		t.Fatalf("expected tampered hooks.json to be caught via symlink, got %+v", tampered)
	}
}
