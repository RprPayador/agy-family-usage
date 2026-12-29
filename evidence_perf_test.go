package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStepsStaticZeroCopyAndFallbackOnConcurrentWrite(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	quiescedMod := now.Add(-15 * time.Second)

	t.Run("static_zero_copy_no_sidecars", func(t *testing.T) {
		globalStepDBCache.clear()
		appDir := t.TempDir()
		writeStep(t, appDir, "conv-static", "resp-static-000001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 2500, Output: 500})
		folder := filepath.Join(appDir, "conversations")
		dbPath := filepath.Join(folder, "conv-static.db")
		if err := os.Chtimes(dbPath, quiescedMod, quiescedMod); err != nil {
			t.Fatal(err)
		}

		beforeCopies := stepSnapshotCopies.Load()
		got, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
		if err != nil {
			t.Fatalf("static direct read failed: %v", err)
		}
		if missingMeta != 0 || len(got) != 1 || got[0].ID != "resp-static-000001" || got[0].Model != "gemini-4-neon" {
			t.Fatalf("unexpected static read result: got=%+v missingMeta=%d", got, missingMeta)
		}
		if delta := stepSnapshotCopies.Load() - beforeCopies; delta != 0 {
			t.Fatalf("expected 0 snapshot copies for static DB, got %d", delta)
		}
		entries, err := os.ReadDir(folder)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "conv-static.db" {
			t.Fatalf("source directory must remain untouched (no -shm/-wal created), got %d entries", len(entries))
		}
	})

	t.Run("static_zero_copy_with_empty_wal", func(t *testing.T) {
		globalStepDBCache.clear()
		appDir := t.TempDir()
		writeStep(t, appDir, "conv-empty-wal", "resp-empty-wal-001", "gemini-4-carbon-d", now.Add(-10*time.Minute), tokens{Input: 1500, Output: 300})
		folder := filepath.Join(appDir, "conversations")
		dbPath := filepath.Join(folder, "conv-empty-wal.db")
		if err := os.WriteFile(dbPath+"-wal", nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dbPath, quiescedMod, quiescedMod); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dbPath+"-wal", quiescedMod, quiescedMod); err != nil {
			t.Fatal(err)
		}

		beforeCopies := stepSnapshotCopies.Load()
		got, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
		if err != nil {
			t.Fatalf("static direct read with 0-byte WAL failed: %v", err)
		}
		if missingMeta != 0 || len(got) != 1 || got[0].ID != "resp-empty-wal-001" {
			t.Fatalf("unexpected result: got=%+v missingMeta=%d", got, missingMeta)
		}
		if delta := stepSnapshotCopies.Load() - beforeCopies; delta != 0 {
			t.Fatalf("expected 0 snapshot copies with 0-byte WAL, got %d", delta)
		}
		if _, err := os.Lstat(dbPath + "-shm"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("direct read must not create -shm in source dir, stat err=%v", err)
		}
	})

	t.Run("fallback_on_concurrent_write_during_direct_read", func(t *testing.T) {
		globalStepDBCache.clear()
		appDir := t.TempDir()
		writeStep(t, appDir, "conv-fallback", "resp-fallback-0001", "gemini-4-neon-d", now.Add(-12*time.Minute), tokens{Input: 1000, Output: 200})
		dbPath := filepath.Join(appDir, "conversations", "conv-fallback.db")
		if err := os.Chtimes(dbPath, quiescedMod, quiescedMod); err != nil {
			t.Fatal(err)
		}

		var statCalls atomic.Int64
		origStat := statStepDBFn
		t.Cleanup(func() { statStepDBFn = origStat })
		statStepDBFn = func(path string) (stepDBFingerprint, time.Time, error) {
			if filepath.Clean(path) == filepath.Clean(dbPath) {
				// Call 1: stepsWithDiag initial stat
				// Call 2: readStepRecordsOnce beforeFP (sees quiescent DB -> enters direct read)
				// Call 3: readStepRecordsOnce afterFP after direct read -> inject a concurrent write!
				if statCalls.Add(1) == 3 {
					db, openErr := sql.Open("sqlite", dbPath)
					if openErr != nil {
						return stepDBFingerprint{}, time.Time{}, openErr
					}
					insertStepRow(t, db, "resp-fallback-0002", "gemini-4-carbon-d", now.Add(-8*time.Minute), tokens{Input: 2000, Output: 400}, true)
					_ = db.Close()
				}
			}
			return origStat(path)
		}

		beforeCopies := stepSnapshotCopies.Load()
		got, diag, err := stepsWithDiag(t.Context(), dbPath, since, now, func(call) bool { return true })
		if err != nil {
			t.Fatalf("fallback scan failed: %v", err)
		}
		if diag.missingMeta != 0 || diag.snapshotInconsistent {
			t.Fatalf("unexpected diag after clean fallback: %+v", diag)
		}
		if delta := stepSnapshotCopies.Load() - beforeCopies; delta != 1 {
			t.Fatalf("expected 1 fallback snapshot copy when afterFP != beforeFP, got %d", delta)
		}
		if len(got) != 2 {
			t.Fatalf("expected both initial and concurrently written calls after fallback, got %+v", got)
		}
	})
}

func TestStepsSHMMtimeJitterHitsCacheWithoutRecopy(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "conv-shm-debounce.db")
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
	insertStepRow(t, db, "resp-shm-debounce-01", "gemini-4-neon-d", now.Add(-15*time.Minute), tokens{Input: 3000, Output: 600}, true)

	before := stepSnapshotCopies.Load()
	got1, missing1, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil || missing1 != 0 || len(got1) != 1 {
		t.Fatalf("initial scan failed: got=%+v missing=%d err=%v", got1, missing1, err)
	}
	afterFirst := stepSnapshotCopies.Load()
	if afterFirst-before != 1 {
		t.Fatalf("expected 1 snapshot copy on cold WAL DB, got %d", afterFirst-before)
	}

	// Update ONLY -shm mtime to simulate read-only mtime jitter without any DB/WAL writes.
	shmPath := dbPath + "-shm"
	if _, err := os.Lstat(shmPath); err != nil {
		t.Fatalf("expected -shm sidecar to exist in WAL mode: %v", err)
	}
	jitterTime := now.Add(5 * time.Second)
	if err := os.Chtimes(shmPath, jitterTime, jitterTime); err != nil {
		t.Fatal(err)
	}

	got2, missing2, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
	if err != nil || missing2 != 0 || len(got2) != 1 || got2[0].ID != "resp-shm-debounce-01" {
		t.Fatalf("second scan failed after -shm jitter: got=%+v missing=%d err=%v", got2, missing2, err)
	}
	if delta := stepSnapshotCopies.Load() - afterFirst; delta != 0 {
		t.Fatalf("expected 0 snapshot copies on -shm mtime jitter (cache hit), got %d", delta)
	}
}

func TestCopyStepFileCancellableAndPerDBTimeout(t *testing.T) {
	t.Run("copyStepFile_canceled_context", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "large.db")
		dst := filepath.Join(dir, "copy.db")
		if err := os.WriteFile(src, make([]byte, 4<<20), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		remaining := int64(16 << 20)
		retryable, err := copyStepFile(ctx, src, dst, &remaining, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if retryable {
			t.Fatal("canceled copy must not be marked retryable")
		}
	})

	t.Run("copyStepFile_deadline_exceeded", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "large.db")
		dst := filepath.Join(dir, "copy.db")
		if err := os.WriteFile(src, make([]byte, 4<<20), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		remaining := int64(16 << 20)
		retryable, err := copyStepFile(ctx, src, dst, &remaining, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if retryable {
			t.Fatal("deadline-exceeded copy must not be marked retryable")
		}
	})

	t.Run("per_db_timeout_before_copy_aborts_early", func(t *testing.T) {
		globalStepDBCache.clear()
		now := time.Now().Truncate(time.Second)
		appDir := t.TempDir()
		writeStep(t, appDir, "conv-timeout-early", "resp-timeout-early-01", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 1000, Output: 200})
		dbPath := filepath.Join(appDir, "conversations", "conv-timeout-early.db")

		origCtx := newConversationDBContext
		newConversationDBContext = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithDeadline(ctx, time.Now().Add(-time.Second))
		}
		t.Cleanup(func() { newConversationDBContext = origCtx })

		beforeCopies := stepSnapshotCopies.Load()
		_, _, _, _, retryable, err := readStepRecordsOnce(t.Context(), dbPath)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if retryable {
			t.Fatal("per-DB deadline exceeded must not be retryable")
		}
		if delta := stepSnapshotCopies.Load() - beforeCopies; delta != 0 {
			t.Fatalf("expected 0 snapshot copies when per-DB timeout already expired before copy, got %d", delta)
		}
	})
}

func TestStepsBatchedGenMetadataParity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-2 * time.Hour)

	t.Run("multi_batch_over_256_rows", func(t *testing.T) {
		globalStepDBCache.clear()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "conv-many-gen.db")
		db, err := sql.Open("sqlite", dbPath)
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
		const total = 300
		tx, err := db.Begin()
		if err != nil {
			db.Close()
			t.Fatal(err)
		}
		for i := range total {
			model := "gemini-4-neon-d"
			if i%2 == 1 {
				model = "gemini-4-carbon-d"
			}
			if _, err := tx.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", i, field(1, field(19, []byte(model)))); err != nil {
				_ = tx.Rollback()
				db.Close()
				t.Fatal(err)
			}
			at := now.Add(-time.Hour + time.Duration(i)*time.Second)
			meta := varintField(2, 1000)
			meta = append(meta, varintField(3, 200)...)
			meta = append(meta, field(11, []byte(fmt.Sprintf("resp-batch-%06d", i)))...)
			raw := field(1, varintField(1, uint64(at.Unix())))
			raw = append(raw, field(8, varintField(1, uint64(at.Add(time.Second).Unix())))...)
			raw = append(raw, field(9, meta)...)
			loc := varintField(2, 1)
			if i != 0 {
				loc = append(loc, varintField(3, uint64(i))...)
			}
			raw = append(raw, field(20, loc)...)
			if _, err := tx.Exec("INSERT INTO steps(metadata) VALUES(?)", raw); err != nil {
				_ = tx.Rollback()
				db.Close()
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			db.Close()
			t.Fatal(err)
		}
		db.Close()

		got, diag, err := stepsWithDiag(t.Context(), dbPath, since, now, func(call) bool { return true })
		if err != nil {
			t.Fatalf("multi-batch scan failed: %v", err)
		}
		if diag.missingMeta != 0 || diag.genBudgetTruncated || diag.stepsTruncated {
			t.Fatalf("unexpected diag: %+v", diag)
		}
		if len(got) != total {
			t.Fatalf("expected %d calls across multiple gen_metadata batches, got %d", total, len(got))
		}
	})

	t.Run("batch_missing_meta_transient_retry_recovery", func(t *testing.T) {
		globalStepDBCache.clear()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "conv-batch-retry.db")
		db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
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
		insertStepRow(t, db, "resp-batch-ok-0001", "gemini-4-neon-d", now.Add(-20*time.Minute), tokens{Input: 1000, Output: 200}, true)
		insertStepRow(t, db, "resp-batch-miss-02", "gemini-4-carbon-d", now.Add(-19*time.Minute), tokens{Input: 1500, Output: 300}, false)

		done := make(chan error, 1)
		go func() {
			time.Sleep(35 * time.Millisecond)
			_, execErr := db.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", 101, field(1, field(19, []byte("gemini-4-carbon-d"))))
			done <- execErr
		}()

		got, diag, err := stepsWithDiag(t.Context(), dbPath, since, now, func(call) bool { return true })
		if execErr := <-done; execErr != nil {
			t.Fatalf("delayed gen_metadata insert failed: %v", execErr)
		}
		if err != nil || diag.missingMeta != 0 || len(got) != 2 {
			t.Fatalf("expected transient missingMeta recovery in batch query, got=%+v diag=%+v err=%v", got, diag, err)
		}
	})
}

func TestEvidenceConcurrentWorkerPoolSecurityAndWAL(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	dirs := testPaths(t)
	stubIdentity(t, account)

	// Dir A: owned by current account, contains valid calls, conflicting duplicates,
	// a cold old DB (to be pruned), and an active WAL DB with concurrent writes.
	dirA := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	// Dir B: foreign account directory (no owner == dirB for current account),
	// contains a foreign-owner call that MUST still be scanned and rejected.
	dirB := filepath.Join(dirs.home, ".gemini", "antigravity-cli-foreign")
	// Dir C: no log directory at all, contains an unverified recent .db that
	// MUST still be scanned and counted under unverified-conversation.
	dirC := filepath.Join(dirs.home, ".gemini", "antigravity-cli-nolog")

	// Register Dir B and Dir C via ~/.t3 or ~/.gemini/antigravity-acp-slot-* so cliDirs discovers them.
	// Use standard cliDirs discovery locations under dirs.home:
	// - ~/.gemini/antigravity-cli (dirA)
	// - ~/.t3/userdata/providers/antigravity/p1/antigravity-acp (dirB)
	// - ~/.t3/userdata/providers/antigravity/p2/antigravity-acp (dirC)
	dirB = filepath.Join(dirs.home, ".t3", "userdata", "providers", "antigravity", "p1", "antigravity-acp")
	dirC = filepath.Join(dirs.home, ".t3", "userdata", "providers", "antigravity", "p2", "antigravity-acp")

	const (
		goodID1      = "resp-conc-good-00001"
		goodID2      = "resp-conc-good-00002"
		walInitID    = "resp-conc-wal-000001"
		conflictID   = "resp-conc-conflict-1"
		foreignID    = "resp-conc-foreign-01"
		unverifiedID = "resp-conc-unverif-01"
		coldOldID    = "resp-conc-cold-old-1"
	)

	writeLog(t, dirA, account, goodID1, goodID2, walInitID, conflictID)
	writeStep(t, dirA, "conv-good-1", goodID1, "gemini-4-neon-d", now.Add(-20*time.Minute), tokens{Input: 1000, Output: 200})
	writeStep(t, dirA, "conv-good-2", goodID2, "gemini-4-carbon-d", now.Add(-18*time.Minute), tokens{Input: 2000, Output: 400})
	// Two DBs in dirA with conflicting token counts for conflictID -> conflicting-duplicate.
	writeStep(t, dirA, "conv-conflict-a", conflictID, "gemini-4-neon-d", now.Add(-16*time.Minute), tokens{Input: 1000, Output: 200})
	writeStep(t, dirA, "conv-conflict-b", conflictID, "gemini-4-neon-d", now.Add(-16*time.Minute), tokens{Input: 9999, Output: 200})
	// Cold old DB outside [since, now] -> safely pruned.
	writeStep(t, dirA, "conv-cold-old", coldOldID, "gemini-4-neon-d", since.Add(-3*time.Hour), tokens{Input: 500, Output: 100})
	coldPath := filepath.Join(dirA, "conversations", "conv-cold-old.db")
	oldMod := since.Add(-2 * time.Hour)
	if err := os.Chtimes(coldPath, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}

	// Foreign account log + DB in dirB.
	logDirB := filepath.Join(dirB, "log")
	if err := os.MkdirAll(logDirB, 0700); err != nil {
		t.Fatal(err)
	}
	foreignLog := "I1218 09:05:22.100000 100 server_oauth.go:1] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\n" +
		"I1218 09:05:23.100000 100 http_helpers.go:1] URL: https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: " + foreignID + "\n"
	if err := os.WriteFile(filepath.Join(logDirB, "acp-server-20261218_090522-1001.log"), []byte(foreignLog), 0600); err != nil {
		t.Fatal(err)
	}
	writeStep(t, dirB, "conv-foreign", foreignID, "gemini-4-carbon-d", now.Add(-15*time.Minute), tokens{Input: 5000, Output: 1000})

	// Unverified DB in dirC (no logs at all).
	writeStep(t, dirC, "conv-unverified", unverifiedID, "gemini-4-helium-d", now.Add(-14*time.Minute), tokens{Input: 800, Output: 100})

	// Active WAL DB in dirA with concurrent writes during evidenceWithConflicts.
	walDBPath := filepath.Join(dirA, "conversations", "conv-active-wal.db")
	writerDB, err := sql.Open("sqlite", walDBPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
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
	insertStepRow(t, writerDB, walInitID, "gemini-4-neon-d", now.Add(-12*time.Minute), tokens{Input: 1200, Output: 300}, true)

	stopWriter := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for i := 1; i <= 10; i++ {
			select {
			case <-stopWriter:
				return
			default:
			}
			var gen int
			if err := writerDB.QueryRow("SELECT COALESCE(MAX(idx),-1)+1 FROM gen_metadata").Scan(&gen); err != nil {
				return
			}
			if _, err := writerDB.Exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", gen, field(1, field(19, []byte("gemini-4-neon-d")))); err != nil {
				return
			}
			callAt := now.Add(-10*time.Minute + time.Duration(i)*time.Second)
			meta := varintField(2, 100)
			meta = append(meta, varintField(3, 50)...)
			meta = append(meta, field(11, []byte("resp-wal-bg-"+strconv.Itoa(i)))...)
			raw := field(1, varintField(1, uint64(callAt.Unix())))
			raw = append(raw, field(8, varintField(1, uint64(callAt.Add(time.Second).Unix())))...)
			raw = append(raw, field(9, meta)...)
			loc := append(varintField(2, 1), varintField(3, uint64(gen))...)
			raw = append(raw, field(20, loc)...)
			_, _ = writerDB.Exec("INSERT INTO steps(metadata) VALUES(?)", raw)
			time.Sleep(3 * time.Millisecond)
		}
	}()

	found, skips, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	close(stopWriter)
	writerWG.Wait()

	for _, want := range []string{goodID1, goodID2, walInitID} {
		if _, ok := found[want]; !ok {
			t.Fatalf("missing expected valid call %s in found=%+v skips=%v", want, found, skips)
		}
	}
	for _, forbidden := range []string{conflictID, foreignID, unverifiedID, coldOldID} {
		if _, ok := found[forbidden]; ok {
			t.Fatalf("forbidden call %s leaked into found=%+v", forbidden, found)
		}
	}
	if skips["foreign-owner"] != 1 {
		t.Fatalf("expected skips[foreign-owner]=1, got %v", skips)
	}
	if skips["unverified-conversation"] < 1 {
		t.Fatalf("expected skips[unverified-conversation]>=1, got %v", skips)
	}
	if skips["conflicting-duplicate"] != 1 {
		t.Fatalf("expected skips[conflicting-duplicate]=1, got %v", skips)
	}
	if !rejectedIDs[conflictID] {
		t.Fatalf("expected %s in rejectedIDs, got %v", conflictID, rejectedIDs)
	}
	// Verify deterministic repeat scan after writer stops.
	globalStepDBCache.clear()
	found2, skips2, rejected2 := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(found2) != len(found) {
		t.Fatalf("non-deterministic found count: %d vs %d", len(found2), len(found))
	}
	for _, key := range []string{"foreign-owner", "conflicting-duplicate"} {
		if skips2[key] != skips[key] {
			t.Fatalf("non-deterministic skip %s: %d vs %d", key, skips2[key], skips[key])
		}
	}
	if !slices.Equal([]bool{rejected2[conflictID]}, []bool{rejectedIDs[conflictID]}) {
		t.Fatalf("non-deterministic rejectedIDs: %v vs %v", rejected2, rejectedIDs)
	}
}

func TestScanTimeoutDiagnosticsAndNoIncompletePersistence(t *testing.T) {
	t.Run("evidenceWithConflicts_expired_ctx_records_scan_timeout", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		since := now.Add(-time.Hour)
		dirs := testPaths(t)
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		writeLog(t, cli, account, "resp-expired-00001")
		writeStep(t, cli, "conv-expired", "resp-expired-00001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 1000, Output: 200})

		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()

		calls, skips, rejected := dirs.evidenceWithConflicts(ctx, scope{CLI: true}, account, anchorBook{}, since, now)
		if calls != nil || rejected != nil {
			t.Fatalf("expected nil calls/rejected on expired ctx, got calls=%+v rejected=%+v", calls, rejected)
		}
		if skips["scan-timeout"] < 1 {
			t.Fatalf("expected skips[scan-timeout] >= 1, got %v", skips)
		}
	})

	t.Run("syncRun_timeout_propagates_scan_timeout_and_skips_ledger_persist", func(t *testing.T) {
		globalStepDBCache.clear()
		now := time.Now().Truncate(time.Second)
		dirs, _, _ := joinedPanel(t, now)
		base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		writeLog(t, cli, account, "resp-synctimeout-01")
		writeStep(t, cli, "conv-synctimeout", "resp-synctimeout-01", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})

		origTimeout := syncRunTimeout
		syncRunTimeout = 600 * time.Millisecond
		t.Cleanup(func() { syncRunTimeout = origTimeout })

		origStat := statStepDBFn
		t.Cleanup(func() { statStepDBFn = origStat })
		statStepDBFn = func(path string) (stepDBFingerprint, time.Time, error) {
			time.Sleep(700 * time.Millisecond)
			return origStat(path)
		}

		status := dirs.syncRun(false)
		if status.Skipped["scan-timeout"] < 1 {
			t.Fatalf("expected syncRun status.Skipped[scan-timeout] >= 1, got status=%+v", status)
		}
		saved, _, stateErr := dirs.loadSlotState(loginSlotKey(account), true)
		if stateErr != nil {
			t.Fatalf("failed to load slot state: %v", stateErr)
		}
		if saved.Skipped["scan-timeout"] < 1 {
			t.Fatalf("expected persisted saved.Skipped[scan-timeout] >= 1, got saved=%+v", saved)
		}
		if book, loaded := dirs.loadVerifiedCalls(); loaded && len(book.Calls) > 0 {
			t.Fatalf("timed-out syncRun must not persist incomplete verified calls, got %+v", book.Calls)
		}
	})

	t.Run("scanPersonalReadOnly_timeout_does_not_persist_incomplete_view", func(t *testing.T) {
		globalStepDBCache.clear()
		now := time.Now().Truncate(time.Second)
		dirs, member, _ := joinedPanel(t, now)
		base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		writeLog(t, cli, account, "resp-personal-to-01")
		writeStep(t, cli, "conv-personal-to", "resp-personal-to-01", "gemini-4-neon-d", base, tokens{Input: 1000, Output: 200})

		panel := dirs.panelStatus()
		_ = os.Remove(filepath.Join(dirs.data, personalFile))
		_ = os.Remove(filepath.Join(dirs.data, personalViewFile))

		expiredCtx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		got := dirs.scanPersonalReadOnly(expiredCtx, member, account, panel.Report, nil, now.UnixMilli())
		if len(got) != 0 {
			t.Fatalf("expected empty visible fallback on expired scanPersonalReadOnly ctx, got %+v", got)
		}
		if _, err := os.Stat(filepath.Join(dirs.data, personalViewFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("timed-out scanPersonalReadOnly must not persist personal-view cache, stat err=%v", err)
		}
	})
}
