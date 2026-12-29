package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func insertStepRow(t *testing.T, db *sql.DB, responseID, model string, at time.Time, counts tokens, withGenMeta bool) {
	t.Helper()
	var generator int
	if err := db.QueryRow("SELECT COALESCE(MAX(idx),-1)+1 FROM gen_metadata").Scan(&generator); err != nil {
		t.Fatal(err)
	}
	if withGenMeta {
		if _, err := db.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", generator, field(1, field(19, []byte(model)))); err != nil {
			t.Fatal(err)
		}
	} else {
		generator += 100
	}
	meta := varintField(2, uint64(counts.Input))
	meta = append(meta, varintField(3, uint64(counts.Output))...)
	meta = append(meta, varintField(4, uint64(counts.Write))...)
	meta = append(meta, varintField(5, uint64(counts.Read))...)
	meta = append(meta, field(11, []byte(responseID))...)
	seconds := func(stamp time.Time) []byte {
		return varintField(1, uint64(stamp.Unix()))
	}
	raw := field(1, seconds(at))
	raw = append(raw, field(8, seconds(at.Add(time.Second)))...)
	raw = append(raw, field(9, meta)...)
	location := varintField(2, 1)
	if generator != 0 {
		location = append(location, varintField(3, uint64(generator))...)
	}
	raw = append(raw, field(20, location)...)
	if _, err := db.Exec("INSERT INTO steps(metadata) VALUES(?)", raw); err != nil {
		t.Fatal(err)
	}
}

func TestStepsConcurrentWritesAndCheckpoint(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	appDir := t.TempDir()
	folder := filepath.Join(appDir, "conversations")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(folder, "conv-concurrent.db")

	writerDB, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer writerDB.Close()

	if _, err := writerDB.Exec("CREATE TABLE steps(idx INTEGER PRIMARY KEY, metadata BLOB)"); err != nil {
		t.Fatal(err)
	}
	if _, err := writerDB.Exec("CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)"); err != nil {
		t.Fatal(err)
	}
	insertStepRow(t, writerDB, "resp-concurrent-init", "gemini-4-neon-d", now.Add(-20*time.Minute), tokens{Input: 1000, Output: 200}, true)

	const totalWrites = 20
	var wg sync.WaitGroup
	writeErrCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= totalWrites; i++ {
			id := "resp-concurrent-" + strconv.Itoa(i)
			callAt := now.Add(-15*time.Minute + time.Duration(i)*time.Second)
			var gen int
			if err := writerDB.QueryRow("SELECT COALESCE(MAX(idx),-1)+1 FROM gen_metadata").Scan(&gen); err != nil {
				writeErrCh <- err
				return
			}
			if _, err := writerDB.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", gen, field(1, field(19, []byte("gemini-4-carbon-d")))); err != nil {
				writeErrCh <- err
				return
			}
			meta := varintField(2, 500)
			meta = append(meta, varintField(3, 100)...)
			meta = append(meta, field(11, []byte(id))...)
			raw := field(1, varintField(1, uint64(callAt.Unix())))
			raw = append(raw, field(8, varintField(1, uint64(callAt.Add(time.Second).Unix())))...)
			raw = append(raw, field(9, meta)...)
			loc := append(varintField(2, 1), varintField(3, uint64(gen))...)
			raw = append(raw, field(20, loc)...)
			if _, err := writerDB.Exec("INSERT INTO steps(metadata) VALUES(?)", raw); err != nil {
				writeErrCh <- err
				return
			}
			if i%5 == 0 {
				if _, err := writerDB.Exec("PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
					writeErrCh <- err
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	for i := 0; i < 15; i++ {
		got, missingMeta, readErr := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
		if readErr != nil {
			t.Fatalf("scan %d failed during concurrent writes: %v", i, readErr)
		}
		if missingMeta != 0 {
			t.Fatalf("scan %d unexpected missingMeta=%d", i, missingMeta)
		}
		foundInit := slices.ContainsFunc(got, func(c call) bool { return c.ID == "resp-concurrent-init" })
		if !foundInit {
			t.Fatalf("scan %d missing initial committed call, got %d calls", i, len(got))
		}
		time.Sleep(5 * time.Millisecond)
	}

	wg.Wait()
	select {
	case err := <-writeErrCh:
		t.Fatalf("concurrent writer failed: %v", err)
	default:
	}

	got, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil {
		t.Fatalf("final scan failed: %v", err)
	}
	if missingMeta != 0 {
		t.Fatalf("final scan unexpected missingMeta=%d", missingMeta)
	}
	if len(got) != totalWrites+1 {
		t.Fatalf("expected %d committed calls after concurrent writes, got %d", totalWrites+1, len(got))
	}
}

func TestStepsOrphanWALRecoveryWithoutTouchingSourceDir(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)

	srcDir := t.TempDir()
	srcDB := filepath.Join(srcDir, "live.db")
	db, err := sql.Open("sqlite", srcDB+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE steps(idx INTEGER PRIMARY KEY, metadata BLOB)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	insertStepRow(t, db, "resp-orphan-wal-0001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 4000, Output: 800}, true)

	// Copy only .db and -wal (omitting -shm) while the WAL frames are uncheckpointed.
	orphanDir := filepath.Join(t.TempDir(), "conversations")
	if err := os.MkdirAll(orphanDir, 0700); err != nil {
		db.Close()
		t.Fatal(err)
	}
	orphanDB := filepath.Join(orphanDir, "conv-orphan.db")
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(srcDB + suffix)
		if err != nil {
			db.Close()
			t.Fatalf("read %s: %v", srcDB+suffix, err)
		}
		if err := os.WriteFile(orphanDB+suffix, data, 0600); err != nil {
			db.Close()
			t.Fatalf("write %s: %v", orphanDB+suffix, err)
		}
	}
	db.Close()

	walInfo, err := os.Lstat(orphanDB + "-wal")
	if err != nil || walInfo.Size() == 0 {
		t.Fatalf("expected non-empty orphan -wal, err=%v info=%v", err, walInfo)
	}
	if _, err := os.Lstat(orphanDB + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing -shm before scan, got err=%v", err)
	}

	got, missingMeta, err := steps(t.Context(), orphanDB, since, now, func(call) bool { return true })
	if err != nil {
		t.Fatalf("expected orphan WAL recovery to succeed, got err=%v", err)
	}
	if missingMeta != 0 {
		t.Fatalf("expected missingMeta=0, got %d", missingMeta)
	}
	if len(got) != 1 || got[0].ID != "resp-orphan-wal-0001" || got[0].Model != "gemini-4-neon" {
		t.Fatalf("unexpected recovered calls: %+v", got)
	}

	// Verify original directory was NOT modified (no -shm created).
	if _, err := os.Lstat(orphanDB + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("steps() must not create -shm in original directory, stat err=%v", err)
	}
	entries, err := os.ReadDir(orphanDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected only .db and -wal in original dir, got %d entries", len(entries))
	}
}

func TestStepsRejectsCorruptAndSymlinkAndReportsMissingGenMetadata(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	dirs := testPaths(t)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

	writeLog(t, cli, account, "resp-ok-0001", "resp-missing-meta-0002")
	writeStep(t, cli, "conv-good", "resp-ok-0001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 2000, Output: 400})

	// Add a step whose gen_metadata row is missing in conv-good.db.
	goodDBPath := filepath.Join(cli, "conversations", "conv-good.db")
	db, err := sql.Open("sqlite", goodDBPath)
	if err != nil {
		t.Fatal(err)
	}
	insertStepRow(t, db, "resp-missing-meta-0002", "gemini-4-carbon-d", now.Add(-9*time.Minute), tokens{Input: 1500, Output: 300}, false)
	db.Close()

	// Add a corrupted .db file alongside the valid one.
	corruptPath := filepath.Join(cli, "conversations", "conv-corrupt.db")
	if err := os.WriteFile(corruptPath, []byte("not a valid sqlite database"), 0600); err != nil {
		t.Fatal(err)
	}

	// Direct steps() checks.
	if _, _, err := steps(t.Context(), corruptPath, since, now, func(call) bool { return true }); err == nil {
		t.Fatal("expected steps() to return error on corrupt database")
	}
	gotGood, missingMeta, err := steps(t.Context(), goodDBPath, since, now, func(call) bool { return true })
	if err != nil {
		t.Fatalf("unexpected error on conv-good.db: %v", err)
	}
	if len(gotGood) != 1 || gotGood[0].ID != "resp-ok-0001" || missingMeta != 1 {
		t.Fatalf("expected 1 valid call and missingMeta=1, got=%+v missingMeta=%d", gotGood, missingMeta)
	}

	// evidence() must propagate both db-read-error and gen-metadata-missing into skips.
	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(calls) != 1 || calls["resp-ok-0001"].Model != "gemini-4-neon" {
		t.Fatalf("expected valid call to still be collected, got %+v", calls)
	}
	if skips["db-read-error"] != 1 {
		t.Fatalf("expected skips[db-read-error]=1, got %v", skips)
	}
	if skips["gen-metadata-missing"] != 1 {
		t.Fatalf("expected skips[gen-metadata-missing]=1, got %v", skips)
	}

	// Context cancellation stops immediately without hanging.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := steps(canceledCtx, corruptPath, since, now, func(call) bool { return true }); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestSyncAndPersonalPartialOnCorruptDBAndMissingGenMetadata(t *testing.T) {
	for _, tc := range []struct {
		name      string
		skipKey   string
		corruptDB bool
	}{
		{name: "corrupt_db", skipKey: "db-read-error", corruptDB: true},
		{name: "missing_gen_metadata", skipKey: "gen-metadata-missing", corruptDB: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs, member, _ := joinedPanel(t, now)
			base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
			cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

			writeLog(t, cli, account, "resp-partial-ok-0001", "resp-partial-nometa-0002")
			writeStep(t, cli, "conv-main", "resp-partial-ok-0001", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})

			if tc.corruptDB {
				if err := os.WriteFile(filepath.Join(cli, "conversations", "conv-broken.db"), []byte("corrupt"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := sql.Open("sqlite", filepath.Join(cli, "conversations", "conv-main.db"))
				if err != nil {
					t.Fatal(err)
				}
				insertStepRow(t, db, "resp-partial-nometa-0002", "gemini-4-neon-d", base.Add(time.Minute), tokens{Input: 500, Output: 100}, false)
				db.Close()
			}

			// Verify member.go syncRun marks Partial = true and records skip key.
			status := dirs.syncRun(false)
			if status.State != "sent" {
				t.Fatalf("expected sent state, got %+v", status)
			}
			if status.Skipped[tc.skipKey] != 1 {
				t.Fatalf("expected Skipped[%s]=1, got %v", tc.skipKey, status.Skipped)
			}
			panel := dirs.panelStatus()
			if len(panel.Personal) != 1 || !panel.Personal[0].Partial {
				t.Fatalf("expected member.go personal sample Partial=true, got %+v", panel.Personal)
			}

			// Verify personal.go live fallback scan also marks Partial = true.
			_ = os.Remove(filepath.Join(dirs.data, personalFile))
			_ = os.Remove(filepath.Join(dirs.data, personalViewFile))
			live := dirs.scanPersonalReadOnly(t.Context(), member, account, panel.Report, nil, now.UnixMilli())
			if len(live) != 1 || !live[0].Partial {
				t.Fatalf("expected personal.go live window Partial=true, got %+v", live)
			}
		})
	}
}

func TestCLIDirsOrcaAndOrcadDiscoveryDedupAndSymlinkRejection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	// 1. Headless orcad: ~/.orca/agy-sessions/<slot> and canonical ACP dirs.
	orcadSlot := filepath.Join(dirs.home, ".orca", "agy-sessions", "slot-orcad")
	orcadAgyACP := filepath.Join(dirs.home, ".orca", "antigravity-agy-chat", "antigravity-acp")

	// 2. Desktop Orca: <roaming>/orca/agy-sessions/<slot> and both canonical ACP dirs.
	orcaSlot := filepath.Join(dirs.roaming, "orca", "agy-sessions", "slot-orca")
	orcaAgyACP := filepath.Join(dirs.roaming, "orca", "antigravity-agy-chat", "antigravity-acp")
	orcaChatACP := filepath.Join(dirs.roaming, "orca", "antigravity-chat", "antigravity-acp")

	// 3. Dev Orca via env var: $ORCA_DEV_USER_DATA_PATH/antigravity-chat/antigravity-acp.
	customDevOrca := t.TempDir()
	t.Setenv("ORCA_DEV_USER_DATA_PATH", customDevOrca)
	customDevChatACP := filepath.Join(customDevOrca, "antigravity-chat", "antigravity-acp")

	// 4. Case-insensitive duplicate via ORCA_USER_DATA_PATH pointing to <roaming>/ORCA.
	t.Setenv("ORCA_USER_DATA_PATH", filepath.Join(dirs.roaming, "ORCA"))

	for _, dir := range []string{orcadSlot, orcadAgyACP, orcaSlot, orcaAgyACP, orcaChatACP, customDevChatACP} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	// 5. Symlinked directories that MUST be rejected.
	symlinkTarget := t.TempDir()
	symlinkSlot := filepath.Join(dirs.home, ".orca", "agy-sessions", "slot-symlink")
	symlinkACPDir := filepath.Join(dirs.roaming, "orca-dev", "antigravity-chat")
	symlinkACP := filepath.Join(symlinkACPDir, "antigravity-acp")
	symlinkParent := filepath.Join(customDevOrca, "antigravity-agy-chat")
	if err := os.MkdirAll(filepath.Join(symlinkTarget, "antigravity-acp"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(symlinkACPDir, 0700); err != nil {
		t.Fatal(err)
	}
	symlinksCreated := true
	if err := os.Symlink(symlinkTarget, symlinkSlot); err != nil {
		symlinksCreated = false
		t.Logf("skipping symlink assertions (os.Symlink unavailable): %v", err)
	} else {
		if err := os.Symlink(symlinkTarget, symlinkACP); err != nil {
			symlinksCreated = false
		}
		if err := os.Symlink(symlinkTarget, symlinkParent); err != nil {
			symlinksCreated = false
		}
	}

	got := dirs.cliDirs()
	containsFold := func(target string) int {
		count := 0
		for _, item := range got {
			if strings.EqualFold(item, target) {
				count++
			}
		}
		return count
	}

	for _, want := range []string{orcadSlot, orcadAgyACP, orcaSlot, orcaAgyACP, orcaChatACP, customDevChatACP} {
		if n := containsFold(want); n != 1 {
			t.Fatalf("expected %q exactly once in cliDirs(), got count=%d all=%v", want, n, got)
		}
	}
	if symlinksCreated {
		for _, forbidden := range []string{symlinkSlot, symlinkACP, filepath.Join(symlinkParent, "antigravity-acp")} {
			if n := containsFold(forbidden); n != 0 {
				t.Fatalf("expected symlink path %q to be rejected by cliDirs(), got %v", forbidden, got)
			}
		}
	}

	// Verify end-to-end evidence collection from orcad + Orca canonical ACP dirs.
	writeLog(t, orcadSlot, account, "resp-orcad-slot-0001")
	writeStep(t, orcadSlot, "conv-1", "resp-orcad-slot-0001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 1000, Output: 200})

	writeLog(t, orcaAgyACP, account, "resp-orca-agy-acp-0002")
	writeStep(t, orcaAgyACP, "conv-2", "resp-orca-agy-acp-0002", "gemini-4-carbon-d", now.Add(-9*time.Minute), tokens{Input: 2000, Output: 300})

	writeLog(t, orcaChatACP, account, "resp-orca-chat-acp-0003")
	writeStep(t, orcaChatACP, "conv-3", "resp-orca-chat-acp-0003", "gemini-4-helium-d", now.Add(-8*time.Minute), tokens{Input: 3000, Output: 400})

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(skips) != 0 {
		t.Fatalf("unexpected skips: %v", skips)
	}
	for _, id := range []string{"resp-orcad-slot-0001", "resp-orca-agy-acp-0002", "resp-orca-chat-acp-0003"} {
		if _, ok := calls[id]; !ok {
			t.Fatalf("expected evidence() to collect %s, got %+v", id, calls)
		}
	}
}

func TestCLIDirsOrcaUserDataIsolatedProfilesAndEarlyFallbackSlots(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	// 1. Headless orcad custom root via ORCA_USER_DATA (with duplicate via ORCA_USER_DATA_PATH).
	customOrca := t.TempDir()
	t.Setenv("ORCA_USER_DATA", customOrca)
	t.Setenv("ORCA_USER_DATA_PATH", filepath.Join(customOrca, "."))
	t.Setenv("ORCA_DEV_USER_DATA_PATH", "")

	customSessionSlot := filepath.Join(customOrca, "agy-sessions", "slot-custom-env")
	customManagedACP := filepath.Join(customOrca, "antigravity-chat", "antigravity-acp")

	// 2. Isolated account profiles under <orcaBase>/antigravity-profiles/<accountId>.
	profilesRoot := filepath.Join(customOrca, "antigravity-profiles")
	profileCLI := filepath.Join(profilesRoot, "acct-alpha", "antigravity-cli")
	profileSessionSlot := filepath.Join(profilesRoot, "acct-alpha", "sessions", "slot-profile-fallback")

	// Entries that MUST be skipped under antigravity-profiles.
	loginTmpCLI := filepath.Join(profilesRoot, ".login-temp123", "antigravity-cli")
	selectedHostFile := filepath.Join(profilesRoot, "selected-host")

	for _, dir := range []string{customSessionSlot, customManagedACP, profileCLI, profileSessionSlot, loginTmpCLI} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(selectedHostFile, []byte("acct-alpha"), 0600); err != nil {
		t.Fatal(err)
	}

	// Symlinked profile dir and symlinked antigravity-cli/sessions dirs that MUST be rejected.
	symlinkTarget := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symlinkTarget, "antigravity-cli"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(symlinkTarget, "slot-linked"), 0700); err != nil {
		t.Fatal(err)
	}
	symlinkProfile := filepath.Join(profilesRoot, "acct-symlink")
	symlinkBetaDir := filepath.Join(profilesRoot, "acct-beta")
	symlinkBetaCLI := filepath.Join(symlinkBetaDir, "antigravity-cli")
	symlinkBetaSessions := filepath.Join(symlinkBetaDir, "sessions")
	if err := os.MkdirAll(symlinkBetaDir, 0700); err != nil {
		t.Fatal(err)
	}
	symlinksCreated := true
	if err := os.Symlink(symlinkTarget, symlinkProfile); err != nil {
		symlinksCreated = false
		t.Logf("skipping symlink assertions (os.Symlink unavailable): %v", err)
	} else {
		if err := os.Symlink(filepath.Join(symlinkTarget, "antigravity-cli"), symlinkBetaCLI); err != nil {
			symlinksCreated = false
		}
		if err := os.Symlink(symlinkTarget, symlinkBetaSessions); err != nil {
			symlinksCreated = false
		}
	}

	// 3. ~/.gemini/sessions/* early cross-drive fallback slots.
	geminiSessions := filepath.Join(dirs.home, ".gemini", "sessions")
	slotOnlyLog := filepath.Join(geminiSessions, "hash-only-log")
	slotOnlyConv := filepath.Join(geminiSessions, "hash-only-conv")
	slotOnlyBrain := filepath.Join(geminiSessions, "hash-only-brain")
	slotEmpty := filepath.Join(geminiSessions, "hash-empty")
	slotFileSubdirs := filepath.Join(geminiSessions, "hash-file-subdirs")
	slotSymlinkSubdirs := filepath.Join(geminiSessions, "hash-symlink-subdirs")
	slotItselfSymlink := filepath.Join(geminiSessions, "hash-symlink-slot")

	for _, dir := range []string{
		filepath.Join(slotOnlyLog, "log"),
		filepath.Join(slotOnlyConv, "conversations"),
		filepath.Join(slotOnlyBrain, "brain"),
		slotEmpty,
		slotFileSubdirs,
		slotSymlinkSubdirs,
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, sub := range []string{"brain", "conversations", "log"} {
		if err := os.WriteFile(filepath.Join(slotFileSubdirs, sub), []byte("not-a-dir"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if symlinksCreated {
		for _, sub := range []string{"brain", "conversations", "log"} {
			if err := os.Symlink(symlinkTarget, filepath.Join(slotSymlinkSubdirs, sub)); err != nil {
				symlinksCreated = false
			}
		}
		if err := os.Symlink(slotOnlyLog, slotItselfSymlink); err != nil {
			symlinksCreated = false
		}
	}

	got := dirs.cliDirs()
	containsFold := func(target string) int {
		count := 0
		for _, item := range got {
			if strings.EqualFold(item, target) {
				count++
			}
		}
		return count
	}

	for _, want := range []string{
		customSessionSlot,
		customManagedACP,
		profileCLI,
		profileSessionSlot,
		slotOnlyLog,
		slotOnlyConv,
		slotOnlyBrain,
	} {
		if n := containsFold(want); n != 1 {
			t.Fatalf("expected %q exactly once in cliDirs(), got count=%d all=%v", want, n, got)
		}
	}

	for _, forbidden := range []string{loginTmpCLI, selectedHostFile, slotEmpty, slotFileSubdirs} {
		if n := containsFold(forbidden); n != 0 {
			t.Fatalf("expected %q to be excluded by cliDirs(), got %v", forbidden, got)
		}
	}
	if symlinksCreated {
		for _, forbidden := range []string{
			filepath.Join(symlinkProfile, "antigravity-cli"),
			symlinkBetaCLI,
			filepath.Join(symlinkBetaSessions, "slot-linked"),
			slotSymlinkSubdirs,
			slotItselfSymlink,
		} {
			if n := containsFold(forbidden); n != 0 {
				t.Fatalf("expected symlink path %q to be rejected by cliDirs(), got %v", forbidden, got)
			}
		}
	}

	// Verify end-to-end evidence() collects logs and steps from isolated profiles and early fallback slots.
	writeLog(t, profileCLI, account, "resp-profile-cli-0001")
	writeStep(t, profileCLI, "conv-profile-cli", "resp-profile-cli-0001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 1100, Output: 210})

	writeLog(t, profileSessionSlot, account, "resp-profile-sess-0002")
	writeStep(t, profileSessionSlot, "conv-profile-sess", "resp-profile-sess-0002", "gemini-4-carbon-d", now.Add(-9*time.Minute), tokens{Input: 1200, Output: 220})

	writeLog(t, slotOnlyLog, account, "resp-fallback-log-0003")
	writeStep(t, slotOnlyLog, "conv-fallback-log", "resp-fallback-log-0003", "gemini-4-helium-d", now.Add(-8*time.Minute), tokens{Input: 1300, Output: 230})

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(skips) != 0 {
		t.Fatalf("unexpected skips: %v", skips)
	}
	for _, id := range []string{"resp-profile-cli-0001", "resp-profile-sess-0002", "resp-fallback-log-0003"} {
		if _, ok := calls[id]; !ok {
			t.Fatalf("expected evidence() to collect %s, got %+v", id, calls)
		}
	}
}

func TestStepsFingerprintCacheHitAndInvalidation(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "conv-cache.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec("CREATE TABLE steps(idx INTEGER PRIMARY KEY, metadata BLOB)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)"); err != nil {
		t.Fatal(err)
	}
	insertStepRow(t, db, "resp-cache-0001", "gemini-4-neon-d", now.Add(-40*time.Minute), tokens{Input: 1000, Output: 200}, true)

	before := stepSnapshotCopies.Load()
	got, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil || missingMeta != 0 || len(got) != 1 || got[0].ID != "resp-cache-0001" {
		t.Fatalf("first scan unexpected result: got=%+v missing=%d err=%v", got, missingMeta, err)
	}
	afterFirst := stepSnapshotCopies.Load()
	if afterFirst-before != 1 {
		t.Fatalf("expected 1 snapshot copy on cold cache, got %d", afterFirst-before)
	}

	// Second scan on unchanged DB with a narrower window must hit cache (0 copies).
	gotNarrow, missingMeta, err := steps(t.Context(), dbPath, now.Add(-20*time.Minute), now, func(call) bool { return true })
	if err != nil || missingMeta != 0 || len(gotNarrow) != 0 {
		t.Fatalf("narrow cached scan unexpected result: got=%+v missing=%d err=%v", gotNarrow, missingMeta, err)
	}
	if stepSnapshotCopies.Load() != afterFirst {
		t.Fatalf("expected 0 snapshot copies on cache hit, got %d", stepSnapshotCopies.Load()-afterFirst)
	}

	// Third scan with full window and accept filter must also hit cache.
	acceptCalls := 0
	gotSame, missingMeta, err := steps(t.Context(), dbPath, since, now, func(c call) bool {
		acceptCalls++
		return c.ID == "resp-cache-0001"
	})
	if err != nil || missingMeta != 0 || len(gotSame) != 1 || acceptCalls != 1 {
		t.Fatalf("cached accept scan unexpected result: got=%+v missing=%d acceptCalls=%d err=%v", gotSame, missingMeta, acceptCalls, err)
	}
	if stepSnapshotCopies.Load() != afterFirst {
		t.Fatalf("expected 0 snapshot copies on second cache hit, got %d", stepSnapshotCopies.Load()-afterFirst)
	}

	// Modify DB (appends frames to -wal, changing fingerprint) -> must invalidate cache and re-copy.
	insertStepRow(t, db, "resp-cache-0002", "gemini-4-carbon-d", now.Add(-10*time.Minute), tokens{Input: 2000, Output: 400}, true)
	gotUpdated, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil || missingMeta != 0 || len(gotUpdated) != 2 {
		t.Fatalf("post-write scan unexpected result: got=%+v missing=%d err=%v", gotUpdated, missingMeta, err)
	}
	afterUpdate := stepSnapshotCopies.Load()
	if afterUpdate-afterFirst != 1 {
		t.Fatalf("expected 1 snapshot copy after DB modification, got %d", afterUpdate-afterFirst)
	}

	// Subsequent unchanged scan hits cache again.
	gotUpdatedCached, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil || missingMeta != 0 || len(gotUpdatedCached) != 2 {
		t.Fatalf("post-update cached scan unexpected result: got=%+v missing=%d err=%v", gotUpdatedCached, missingMeta, err)
	}
	if stepSnapshotCopies.Load() != afterUpdate {
		t.Fatalf("expected 0 snapshot copies after cache refresh, got %d", stepSnapshotCopies.Load()-afterUpdate)
	}
}

func TestRemoveStepTempDirRetry(t *testing.T) {
	t.Run("recovers_after_transient_errors", func(t *testing.T) {
		var attempts int
		var sleeps []time.Duration
		transientErr := errors.New("sharing violation")
		err := removeDirWithRetry("dummy-dir", func(string) error {
			attempts++
			if attempts < 3 {
				return transientErr
			}
			return nil
		}, func(d time.Duration) {
			sleeps = append(sleeps, d)
		}, 5)
		if err != nil {
			t.Fatalf("expected retry recovery, got err=%v", err)
		}
		if attempts != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts)
		}
		if len(sleeps) != 2 || sleeps[0] != 20*time.Millisecond || sleeps[1] != 40*time.Millisecond {
			t.Fatalf("unexpected backoff sleeps: %v", sleeps)
		}
	})

	t.Run("treats_not_exist_as_success", func(t *testing.T) {
		var attempts int
		err := removeDirWithRetry("missing-dir", func(string) error {
			attempts++
			return os.ErrNotExist
		}, func(time.Duration) {
			t.Fatal("should not sleep on ErrNotExist")
		}, 5)
		if err != nil || attempts != 1 {
			t.Fatalf("expected immediate success on ErrNotExist, attempts=%d err=%v", attempts, err)
		}
	})

	t.Run("stops_after_max_attempts", func(t *testing.T) {
		var attempts int
		permErr := errors.New("access denied")
		err := removeDirWithRetry("locked-dir", func(string) error {
			attempts++
			return permErr
		}, func(time.Duration) {}, 4)
		if !errors.Is(err, permErr) {
			t.Fatalf("expected permErr, got %v", err)
		}
		if attempts != 4 {
			t.Fatalf("expected 4 attempts, got %d", attempts)
		}
	})
}

func TestCleanupStaleStepTempDirs(t *testing.T) {
	now := time.Now()
	baseDir := t.TempDir()

	expiredDir := filepath.Join(baseDir, stepTempDirPrefix+"expired")
	freshDir := filepath.Join(baseDir, stepTempDirPrefix+"fresh")
	unrelatedDir := filepath.Join(baseDir, "other-prefix-expired")
	symlinkTarget := t.TempDir()
	symlinkDir := filepath.Join(baseDir, stepTempDirPrefix+"symlink")

	for _, d := range []string{expiredDir, freshDir, unrelatedDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "conv.db"), []byte("tmp"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(expiredDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unrelatedDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	symlinkCreated := os.Symlink(symlinkTarget, symlinkDir) == nil

	removed := cleanupStaleStepTempDirs(baseDir, now, stepTempDirMaxAge)
	if removed != 1 {
		t.Fatalf("expected 1 stale dir removed, got %d", removed)
	}
	if _, err := os.Lstat(expiredDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected expired temp dir to be removed, stat err=%v", err)
	}
	if _, err := os.Lstat(freshDir); err != nil {
		t.Fatalf("expected fresh temp dir to remain, stat err=%v", err)
	}
	if _, err := os.Lstat(unrelatedDir); err != nil {
		t.Fatalf("expected unrelated dir to remain, stat err=%v", err)
	}
	if symlinkCreated {
		if _, err := os.Lstat(symlinkDir); err != nil {
			t.Fatalf("expected symlinked dir not to be deleted, stat err=%v", err)
		}
		if _, err := os.Lstat(symlinkTarget); err != nil {
			t.Fatalf("expected symlink target to remain intact, stat err=%v", err)
		}
	}
}

func TestStepsTransientGenMetadataMissingRecoversOnRetry(t *testing.T) {
	t.Run("recovers_without_marking_partial", func(t *testing.T) {
		globalStepDBCache.clear()
		now := time.Now().Truncate(time.Second)
		dirs, member, _ := joinedPanel(t, now)
		base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

		writeLog(t, cli, account, "resp-transient-ok-0001", "resp-transient-meta-0002")
		writeStep(t, cli, "conv-transient", "resp-transient-ok-0001", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})

		// Seed panel.Report pools via an initial clean syncRun.
		if status := dirs.syncRun(false); status.State != "sent" {
			t.Fatalf("expected initial sent state, got %+v", status)
		}
		panel := dirs.panelStatus()
		_ = os.Remove(filepath.Join(dirs.data, personalFile))
		_ = os.Remove(filepath.Join(dirs.data, personalViewFile))

		dbPath := filepath.Join(cli, "conversations", "conv-transient.db")
		db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		insertStepRow(t, db, "resp-transient-meta-0002", "gemini-4-carbon-d", base.Add(time.Minute), tokens{Input: 1500, Output: 300}, false)

		// Concurrently write the missing gen_metadata row (idx = 1 + 100 = 101) after attempt 0
		// so attempt 1 recovers cleanly without triggering gen-metadata-missing or Partial.
		done := make(chan error, 1)
		go func() {
			time.Sleep(35 * time.Millisecond)
			_, execErr := db.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", 101, field(1, field(19, []byte("gemini-4-carbon-d"))))
			done <- execErr
		}()

		live := dirs.scanPersonalReadOnly(t.Context(), member, account, panel.Report, nil, now.UnixMilli())
		if execErr := <-done; execErr != nil {
			t.Fatalf("failed inserting delayed gen_metadata: %v", execErr)
		}
		if len(live) != 1 || live[0].Partial {
			t.Fatalf("expected Partial=false after transient gen_metadata recovery, got %+v", live)
		}
		if len(live[0].Buckets) != 2 {
			t.Fatalf("expected both calls in buckets after retry recovery, got %+v", live[0].Buckets)
		}

		status := dirs.syncRun(false)
		if status.State != "sent" {
			t.Fatalf("expected sent state, got %+v", status)
		}
		if len(status.Skipped) != 0 {
			t.Fatalf("expected no skips after transient gen_metadata recovery, got %v", status.Skipped)
		}
	})

	t.Run("does_not_double_count_skips_across_retries", func(t *testing.T) {
		globalStepDBCache.clear()
		now := time.Now().Truncate(time.Second)
		since := now.Add(-time.Hour)
		dirs := testPaths(t)
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

		writeLog(t, cli, account, "resp-transient-ok-0001", "resp-transient-meta-0002")
		writeStep(t, cli, "conv-transient-skips", "resp-transient-ok-0001", "gemini-4-neon-d", now.Add(-15*time.Minute), tokens{Input: 1000, Output: 200})

		dbPath := filepath.Join(cli, "conversations", "conv-transient-skips.db")
		db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		insertStepRow(t, db, "resp-transient-meta-0002", "gemini-4-carbon-d", now.Add(-14*time.Minute), tokens{Input: 1500, Output: 300}, false)
		insertStepRow(t, db, "resp-unverified-0003", "gemini-4-helium-d", now.Add(-13*time.Minute), tokens{Input: 800, Output: 100}, true)

		done := make(chan error, 1)
		go func() {
			time.Sleep(35 * time.Millisecond)
			_, execErr := db.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", 101, field(1, field(19, []byte("gemini-4-carbon-d"))))
			done <- execErr
		}()

		calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if execErr := <-done; execErr != nil {
			t.Fatalf("failed inserting delayed gen_metadata: %v", execErr)
		}
		if skips["gen-metadata-missing"] != 0 {
			t.Fatalf("expected transient gen_metadata missing to recover on retry, got skips=%v", skips)
		}
		if skips["unverified-conversation"] != 1 {
			t.Fatalf("expected unverified-conversation skip counted once (not multiplied by retries), got skips=%v", skips)
		}
		if len(calls) != 2 || calls["resp-transient-meta-0002"].Model != "gemini-4-carbon" {
			t.Fatalf("expected both calls recovered after retry, got %+v", calls)
		}
	})
}

func TestStepsSkipsCopyingLockedSHMSidecar(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "conv-shm-skip.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE steps(idx INTEGER PRIMARY KEY, metadata BLOB)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	insertStepRow(t, db, "resp-shm-skip-0001", "gemini-4-carbon-d", now.Add(-10*time.Minute), tokens{Input: 3000, Output: 600}, true)

	// Copy .db and -wal to a separate directory and place an unreadable -shm
	// sidecar alongside them to verify snapshot isolation never opens/copies -shm
	// (preventing Windows ERROR_LOCK_VIOLATION on SQLite WAL -shm byte-range locks).
	targetDir := t.TempDir()
	targetDB := filepath.Join(targetDir, "conv-shm-skip.db")
	for _, suffix := range []string{"", "-wal"} {
		data, readErr := os.ReadFile(dbPath + suffix)
		if readErr != nil {
			db.Close()
			t.Fatalf("read %s: %v", dbPath+suffix, readErr)
		}
		if writeErr := os.WriteFile(targetDB+suffix, data, 0600); writeErr != nil {
			db.Close()
			t.Fatalf("write %s: %v", targetDB+suffix, writeErr)
		}
	}
	db.Close()

	shmPath := targetDB + "-shm"
	if err := os.WriteFile(shmPath, []byte("locked-shm-placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shmPath, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shmPath, 0600) })

	got, missingMeta, err := steps(t.Context(), targetDB, since, now, func(call) bool { return true })
	if err != nil {
		t.Fatalf("steps() should skip copying -shm and succeed via .db + -wal, got err=%v", err)
	}
	if missingMeta != 0 {
		t.Fatalf("expected missingMeta=0, got %d", missingMeta)
	}
	if len(got) != 1 || got[0].ID != "resp-shm-skip-0001" || got[0].Model != "gemini-4-carbon" {
		t.Fatalf("unexpected calls recovered with unreadable -shm: %+v", got)
	}
}

func TestStepsSnapshotInconsistentAfterMaxAttemptsPropagatesDiagAndPartial(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	dirs, member, _ := joinedPanel(t, now)
	base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

	writeLog(t, cli, account, "resp-inconsistent-ok-0001")
	writeStep(t, cli, "conv-inconsistent", "resp-inconsistent-ok-0001", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})
	dbPath := filepath.Join(cli, "conversations", "conv-inconsistent.db")

	var statCalls int64
	origStat := statStepDBFn
	t.Cleanup(func() { statStepDBFn = origStat })
	statStepDBFn = func(path string) (stepDBFingerprint, time.Time, error) {
		fp, latestMod, err := origStat(path)
		if err != nil {
			return fp, latestMod, err
		}
		if filepath.Clean(path) == filepath.Clean(dbPath) {
			statCalls++
			fp.wal.mod += statCalls
		}
		return fp, latestMod, nil
	}

	// 1. Direct stepsWithDiag check: 3 inconsistent attempts return valid calls,
	// set diag.snapshotInconsistent=true, and do not populate globalStepDBCache.
	beforeCopies := stepSnapshotCopies.Load()
	got, diag, err := stepsWithDiag(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil {
		t.Fatalf("expected nil error on inconsistent snapshot exhaustion, got %v", err)
	}
	if !diag.snapshotInconsistent {
		t.Fatalf("expected diag.snapshotInconsistent=true, got %+v", diag)
	}
	if len(got) != 1 || got[0].ID != "resp-inconsistent-ok-0001" {
		t.Fatalf("expected valid call preserved on inconsistent snapshot, got %+v", got)
	}
	if copies := stepSnapshotCopies.Load() - beforeCopies; copies != stepsMaxAttempts {
		t.Fatalf("expected %d snapshot copy attempts, got %d", stepsMaxAttempts, copies)
	}
	globalStepDBCache.mu.Lock()
	_, cached := globalStepDBCache.entries[stepCacheKey(dbPath)]
	globalStepDBCache.mu.Unlock()
	if cached {
		t.Fatal("inconsistent snapshot must not be written to globalStepDBCache")
	}

	// 2. evidenceWithConflicts records db-snapshot-inconsistent while keeping valid calls.
	calls, skips, _ := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(calls) != 1 || calls["resp-inconsistent-ok-0001"].Model != "gemini-4-neon" {
		t.Fatalf("expected valid call collected, got %+v", calls)
	}
	if skips["db-snapshot-inconsistent"] != 1 {
		t.Fatalf("expected skips[db-snapshot-inconsistent]=1, got %v", skips)
	}

	// 3. member.go syncRun propagates skip and marks Partial=true.
	status := dirs.syncRun(false)
	if status.State != "sent" {
		t.Fatalf("expected sent state, got %+v", status)
	}
	if status.Skipped["db-snapshot-inconsistent"] != 1 {
		t.Fatalf("expected Skipped[db-snapshot-inconsistent]=1, got %v", status.Skipped)
	}
	panel := dirs.panelStatus()
	if len(panel.Personal) != 1 || !panel.Personal[0].Partial {
		t.Fatalf("expected member.go personal sample Partial=true, got %+v", panel.Personal)
	}

	// 4. personal.go live fallback scan also marks Partial=true.
	_ = os.Remove(filepath.Join(dirs.data, personalFile))
	_ = os.Remove(filepath.Join(dirs.data, personalViewFile))
	live := dirs.scanPersonalReadOnly(t.Context(), member, account, panel.Report, nil, now.UnixMilli())
	if len(live) != 1 || !live[0].Partial {
		t.Fatalf("expected personal.go live window Partial=true, got %+v", live)
	}
}

func TestCLIDirsDefaultLimitsRaisedTo2048(t *testing.T) {
	if maxCLISessionDirs != 2048 {
		t.Fatalf("expected default maxCLISessionDirs=2048, got %d", maxCLISessionDirs)
	}
	if maxConversationDBFiles != 2048 {
		t.Fatalf("expected default maxConversationDBFiles=2048, got %d", maxConversationDBFiles)
	}
	if maxStepDBCacheEntries != 2048 {
		t.Fatalf("expected default maxStepDBCacheEntries=2048, got %d", maxStepDBCacheEntries)
	}
}

func TestCLIDirsFixedPriorityNoT3StarvationAndActiveSlotSorting(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-24 * time.Hour)

	t.Run("over_256_orca_slots_default_limit_and_t3_preserved", func(t *testing.T) {
		dirs := testPaths(t)
		t3Home := t.TempDir()
		t.Setenv("T3CODE_HOME", t3Home)
		t.Setenv("ORCA_USER_DATA_PATH", filepath.Join(dirs.roaming, "ORCA"))

		orcaBase := filepath.Join(dirs.roaming, "orca")
		orcaAgyACP := filepath.Join(orcaBase, "antigravity-agy-chat", "antigravity-acp")
		orcaChatACP := filepath.Join(orcaBase, "antigravity-chat", "antigravity-acp")
		t3ACP := filepath.Join(t3Home, "userdata", "providers", "antigravity", "default", "antigravity-acp")
		for _, dir := range []string{orcaAgyACP, orcaChatACP, t3ACP} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}

		const slotCount = 270
		sessionsRoot := filepath.Join(orcaBase, "agy-sessions")
		for i := range slotCount {
			slot := filepath.Join(sessionsRoot, "slot-"+strconv.Itoa(1000+i))
			if err := os.MkdirAll(slot, 0700); err != nil {
				t.Fatal(err)
			}
		}

		// Symlinked slot must be rejected and not counted.
		symlinkSlot := filepath.Join(sessionsRoot, "slot-symlink-rejected")
		symlinkTarget := t.TempDir()
		symlinkCreated := os.Symlink(symlinkTarget, symlinkSlot) == nil

		got, truncated := dirs.cliDirsWithDiag(since)
		if truncated != 0 {
			t.Fatalf("expected truncated=0 under default limit 2048 with %d slots, got %d", slotCount, truncated)
		}
		// 2 default CLI/ACP + 2 Orca canonical ACP + 1 T3 Code + 270 dynamic slots = 275.
		wantTotal := 5 + slotCount
		if len(got) != wantTotal {
			t.Fatalf("expected %d cliDirs, got %d", wantTotal, len(got))
		}
		// Fixed dirs (including Orca canonical ACP and T3 Code) must appear in the fixed prefix.
		fixedPrefix := got[:5]
		for _, wantFixed := range []string{orcaAgyACP, orcaChatACP, t3ACP} {
			if !slices.ContainsFunc(fixedPrefix, func(p string) bool { return pathEqual(p, wantFixed) }) {
				t.Fatalf("expected fixed dir %q in prefix %v", wantFixed, fixedPrefix)
			}
		}
		if symlinkCreated && slices.ContainsFunc(got, func(p string) bool { return pathEqual(p, symlinkSlot) }) {
			t.Fatalf("expected symlink slot %q to be rejected", symlinkSlot)
		}
	})

	t.Run("small_limit_keeps_fixed_t3_and_newest_active_slots", func(t *testing.T) {
		orig := maxCLISessionDirs
		maxCLISessionDirs = 8 // 5 fixed (2 default + 2 Orca ACP + 1 T3 Code) + 3 dynamic
		t.Cleanup(func() { maxCLISessionDirs = orig })

		dirs := testPaths(t)
		t3Home := t.TempDir()
		t.Setenv("T3CODE_HOME", t3Home)

		orcaBase := filepath.Join(dirs.roaming, "orca")
		orcaAgyACP := filepath.Join(orcaBase, "antigravity-agy-chat", "antigravity-acp")
		orcaChatACP := filepath.Join(orcaBase, "antigravity-chat", "antigravity-acp")
		t3ACP := filepath.Join(t3Home, "userdata", "providers", "antigravity", "default", "antigravity-acp")
		for _, dir := range []string{orcaAgyACP, orcaChatACP, t3ACP} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}

		sessionsRoot := filepath.Join(orcaBase, "agy-sessions")
		oldTime := since.Add(-48 * time.Hour)
		for i := range 7 {
			slot := filepath.Join(sessionsRoot, "aaa-old-"+strconv.Itoa(i))
			if err := os.MkdirAll(slot, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(slot, oldTime, oldTime); err != nil {
				t.Fatal(err)
			}
		}

		// Three lexicographically late slots whose activity comes from log, .db, and -wal mtime.
		slotLog := filepath.Join(sessionsRoot, "zzz-active-log")
		slotDB := filepath.Join(sessionsRoot, "zzz-active-db")
		slotWAL := filepath.Join(sessionsRoot, "zzz-active-wal")

		if err := os.MkdirAll(filepath.Join(slotLog, "log"), 0700); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(slotLog, "log", "acp-server-20261228_100000-1.log")
		if err := os.WriteFile(logFile, []byte("ok\n"), 0600); err != nil {
			t.Fatal(err)
		}
		tLog := now.Add(-30 * time.Minute)
		_ = os.Chtimes(logFile, tLog, tLog)
		_ = os.Chtimes(filepath.Join(slotLog, "log"), oldTime, oldTime)
		_ = os.Chtimes(slotLog, oldTime, oldTime)

		if err := os.MkdirAll(filepath.Join(slotDB, "conversations"), 0700); err != nil {
			t.Fatal(err)
		}
		dbFile := filepath.Join(slotDB, "conversations", "conv.db")
		if err := os.WriteFile(dbFile, []byte("db"), 0600); err != nil {
			t.Fatal(err)
		}
		tDB := now.Add(-20 * time.Minute)
		_ = os.Chtimes(dbFile, tDB, tDB)
		_ = os.Chtimes(filepath.Join(slotDB, "conversations"), oldTime, oldTime)
		_ = os.Chtimes(slotDB, oldTime, oldTime)

		if err := os.MkdirAll(filepath.Join(slotWAL, "conversations"), 0700); err != nil {
			t.Fatal(err)
		}
		walFile := filepath.Join(slotWAL, "conversations", "conv.db-wal")
		if err := os.WriteFile(walFile, []byte("wal"), 0600); err != nil {
			t.Fatal(err)
		}
		tWAL := now.Add(-10 * time.Minute)
		_ = os.Chtimes(walFile, tWAL, tWAL)
		_ = os.Chtimes(filepath.Join(slotWAL, "conversations"), oldTime, oldTime)
		_ = os.Chtimes(slotWAL, oldTime, oldTime)

		got, truncated := dirs.cliDirsWithDiag(since)
		if len(got) != 8 || truncated != 7 {
			t.Fatalf("expected len=8 truncated=7, got len=%d truncated=%d dirs=%v", len(got), truncated, got)
		}
		for _, wantFixed := range []string{orcaAgyACP, orcaChatACP, t3ACP} {
			if !slices.ContainsFunc(got[:5], func(p string) bool { return pathEqual(p, wantFixed) }) {
				t.Fatalf("expected fixed dir %q preserved under small cap, got %v", wantFixed, got[:5])
			}
		}
		dynamicGot := got[5:]
		wantDynamic := []string{slotWAL, slotDB, slotLog}
		for i, want := range wantDynamic {
			if !pathEqual(dynamicGot[i], want) {
				t.Fatalf("expected dynamic[%d]=%q, got %v", i, want, dynamicGot)
			}
		}
	})
}

func TestCLIDirLimitPropagatesDiagAndPartialInSyncAndPersonal(t *testing.T) {
	globalStepDBCache.clear()
	orig := maxCLISessionDirs
	maxCLISessionDirs = 4 // 2 default CLI/ACP + 2 dynamic slots
	t.Cleanup(func() { maxCLISessionDirs = orig })

	now := time.Now().Truncate(time.Second)
	dirs, member, _ := joinedPanel(t, now)
	base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
	since := now.Add(-time.Hour)

	sessionsRoot := filepath.Join(dirs.home, ".orca", "agy-sessions")
	oldTime := since.Add(-48 * time.Hour)
	for i := range 3 {
		slot := filepath.Join(sessionsRoot, "aaa-old-slot-"+strconv.Itoa(i))
		if err := os.MkdirAll(slot, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(slot, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	recent1 := filepath.Join(sessionsRoot, "zzz-recent-1")
	recent2 := filepath.Join(sessionsRoot, "zzz-recent-2")
	writeLog(t, recent1, account, "resp-clilimit-0001")
	writeStep(t, recent1, "conv-1", "resp-clilimit-0001", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})
	writeLog(t, recent2, account, "resp-clilimit-0002")
	writeStep(t, recent2, "conv-2", "resp-clilimit-0002", "gemini-4-carbon-d", base.Add(time.Minute), tokens{Input: 1500, Output: 300})

	// 1. evidenceWithConflicts keeps the 2 recent slots and records skips["cli-dir-limit"]=3.
	calls, skips, _ := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls from recent slots, got %+v", calls)
	}
	if skips["cli-dir-limit"] != 3 {
		t.Fatalf("expected skips[cli-dir-limit]=3, got %+v", skips)
	}
	if len(skips) != 1 {
		t.Fatalf("expected only cli-dir-limit skip key, got %+v", skips)
	}

	// 2. member.go syncRun propagates skip and marks Partial=true.
	status := dirs.syncRun(false)
	if status.State != "sent" {
		t.Fatalf("expected sent state, got %+v", status)
	}
	if status.Skipped["cli-dir-limit"] != 3 {
		t.Fatalf("expected Skipped[cli-dir-limit]=3, got %+v", status.Skipped)
	}
	panel := dirs.panelStatus()
	if len(panel.Personal) != 1 || !panel.Personal[0].Partial {
		t.Fatalf("expected member.go personal sample Partial=true, got %+v", panel.Personal)
	}

	// 3. personal.go scanPersonalReadOnly also marks Partial=true.
	_ = os.Remove(filepath.Join(dirs.data, personalFile))
	_ = os.Remove(filepath.Join(dirs.data, personalViewFile))
	live := dirs.scanPersonalReadOnly(t.Context(), member, account, panel.Report, nil, now.UnixMilli())
	if len(live) != 1 || !live[0].Partial {
		t.Fatalf("expected personal.go live window Partial=true, got %+v", live)
	}
}
