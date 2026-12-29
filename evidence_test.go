package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeStepWithPadding(t *testing.T, dbPath, responseID, model string, padBytes int, at time.Time, counts tokens) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE IF NOT EXISTS steps(idx INTEGER PRIMARY KEY, metadata BLOB)")
	exec("CREATE TABLE IF NOT EXISTS gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)")
	var generator int
	if err := db.QueryRow("SELECT COALESCE(MAX(idx),-1)+1 FROM gen_metadata").Scan(&generator); err != nil {
		t.Fatal(err)
	}
	genPayload := field(1, field(19, []byte(model)))
	if padBytes > 0 {
		// Field 99 is ignored by servedModel() but contributes to row size.
		genPayload = append(genPayload, field(99, bytes.Repeat([]byte("x"), padBytes))...)
	}
	exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", generator, genPayload)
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
	exec("INSERT INTO steps(metadata) VALUES(?)", raw)
}

func TestStepsSQLiteResourceBudgets(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	callAt := now.Add(-10 * time.Minute)

	t.Run("symlink_db_rejected", func(t *testing.T) {
		appDir := t.TempDir()
		writeStep(t, appDir, "real", "resp-symlink-00001", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 500})
		realDB := filepath.Join(appDir, "conversations", "real.db")
		linkDB := filepath.Join(appDir, "conversations", "link.db")
		if err := os.Symlink(realDB, linkDB); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		got, _, err := steps(t.Context(), linkDB, since, now, func(call) bool { return true })
		if err == nil || len(got) != 0 {
			t.Fatalf("symlink .db should be rejected, got=%+v err=%v", got, err)
		}
	})

	t.Run("oversized_db_rejected_before_open", func(t *testing.T) {
		orig := maxConversationDBBytes
		maxConversationDBBytes = 1024
		t.Cleanup(func() { maxConversationDBBytes = orig })

		appDir := t.TempDir()
		writeStep(t, appDir, "big", "resp-big-00000001", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 500})
		dbPath := filepath.Join(appDir, "conversations", "big.db")
		got, _, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
		if err == nil || len(got) != 0 {
			t.Fatalf("oversized .db should be rejected, got=%+v err=%v", got, err)
		}
	})

	t.Run("steps_row_limit_retains_newest_and_reports_skip", func(t *testing.T) {
		orig := maxConversationStepsRows
		maxConversationStepsRows = 3
		t.Cleanup(func() { maxConversationStepsRows = orig })

		dirs := testPaths(t)
		cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		dbPath := filepath.Join(cliDir, "conversations", "many-rows.db")
		var ids []string
		for i := range 8 {
			id := fmt.Sprintf("resp-row-%06d", i)
			ids = append(ids, id)
			writeStepWithPadding(t, dbPath, id, "gemini-4-neon", 0, callAt.Add(time.Duration(i)*time.Second), tokens{Input: 1000, Output: 200})
		}
		writeLog(t, cliDir, account, ids...)

		calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if len(calls) != 3 {
			t.Fatalf("steps row limit returned %d calls, want 3", len(calls))
		}
		for _, wantID := range []string{"resp-row-000005", "resp-row-000006", "resp-row-000007"} {
			if _, ok := calls[wantID]; !ok {
				t.Fatalf("expected newest call %s to be retained under steps row limit, got %+v", wantID, calls)
			}
		}
		if skips["steps-row-limit"] != 1 {
			t.Fatalf("expected skips[steps-row-limit]=1, got %+v", skips)
		}
		// Second scan hits globalStepDBCache and must still report steps-row-limit.
		_, skipsCached := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if skipsCached["steps-row-limit"] != 1 {
			t.Fatalf("expected cached scan to retain skips[steps-row-limit]=1, got %+v", skipsCached)
		}
	})

	t.Run("gen_metadata_cumulative_byte_budget_retains_newest_and_reports_skip", func(t *testing.T) {
		orig := maxGenMetadataTotalBytes
		maxGenMetadataTotalBytes = 4096
		t.Cleanup(func() { maxGenMetadataTotalBytes = orig })

		dirs := testPaths(t)
		cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		dbPath := filepath.Join(cliDir, "conversations", "gen-budget.db")
		// Each gen_metadata blob is ~1800 bytes, so at most 2 fit inside 4096 bytes.
		var ids []string
		for i := range 5 {
			id := fmt.Sprintf("resp-gen-%06d", i)
			ids = append(ids, id)
			writeStepWithPadding(t, dbPath, id, "gemini-4-neon", 1800, callAt.Add(time.Duration(i)*time.Second), tokens{Input: 1000, Output: 200})
		}
		writeLog(t, cliDir, account, ids...)

		calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if len(calls) != 2 {
			t.Fatalf("gen_metadata byte budget returned %d calls, want 2", len(calls))
		}
		for _, wantID := range []string{"resp-gen-000003", "resp-gen-000004"} {
			if _, ok := calls[wantID]; !ok {
				t.Fatalf("expected newest call %s to be retained under gen_metadata budget, got %+v", wantID, calls)
			}
		}
		if skips["gen-metadata-budget"] != 1 {
			t.Fatalf("expected skips[gen-metadata-budget]=1, got %+v", skips)
		}
		// Second scan hits globalStepDBCache and must still report gen-metadata-budget.
		_, skipsCached := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if skipsCached["gen-metadata-budget"] != 1 {
			t.Fatalf("expected cached scan to retain skips[gen-metadata-budget]=1, got %+v", skipsCached)
		}
	})

	t.Run("per_db_timeout_reports_skip", func(t *testing.T) {
		origCtx := newConversationDBContext
		newConversationDBContext = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithDeadline(ctx, time.Now().Add(-time.Second))
		}
		t.Cleanup(func() { newConversationDBContext = origCtx })

		dirs := testPaths(t)
		cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		writeStep(t, cliDir, "timeout-db", "resp-dbtimeout-01", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 500})
		writeLog(t, cliDir, account, "resp-dbtimeout-01")

		calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if len(calls) != 0 {
			t.Fatalf("expected timed-out DB scan to return 0 calls, got %+v", calls)
		}
		if skips["db-timeout"] != 1 {
			t.Fatalf("expected skips[db-timeout]=1, got %+v", skips)
		}

		// Restoring the normal timeout must recover the call (timed-out scan must not poison cache).
		newConversationDBContext = origCtx
		recovered, recoveredSkips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if len(recovered) != 1 {
			t.Fatalf("expected subsequent scan after timeout to recover 1 call, got %+v (skips=%+v)", recovered, recoveredSkips)
		}
		if recoveredSkips["db-timeout"] != 0 {
			t.Fatalf("expected skips[db-timeout]=0 after recovery, got %+v", recoveredSkips)
		}
	})

	t.Run("canceled_context_returns_empty", func(t *testing.T) {
		appDir := t.TempDir()
		writeStep(t, appDir, "timeout", "resp-timeout-0001", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 500})
		dbPath := filepath.Join(appDir, "conversations", "timeout.db")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, _, err := steps(ctx, dbPath, since, now, func(call) bool { return true })
		if err == nil || len(got) != 0 {
			t.Fatalf("canceled context should return error and no calls, got=%+v err=%v", got, err)
		}
	})
}

func TestEvidenceCapsConversationDBFileCount(t *testing.T) {
	orig := maxConversationDBFiles
	maxConversationDBFiles = 2
	t.Cleanup(func() { maxConversationDBFiles = orig })

	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	callAt := now.Add(-10 * time.Minute)
	dirs := testPaths(t)
	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

	var ids []string
	for i := range 5 {
		id := fmt.Sprintf("resp-dbcap-%06d", i)
		ids = append(ids, id)
		writeStep(t, cliDir, fmt.Sprintf("conv-%02d", i), id, "gemini-4-neon", callAt.Add(time.Duration(i)*time.Second), tokens{Input: 1000, Output: 200})
	}
	writeLog(t, cliDir, account, ids...)

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls within DB file cap, got %d", len(calls))
	}
	if skips["db-limit"] != 3 {
		t.Fatalf("expected skips[db-limit]=3, got %+v", skips)
	}
}

func TestEvidencePrunesColdDBsBeforeQuotaAndPrioritizesActiveLatestMod(t *testing.T) {
	globalStepDBCache.clear()
	orig := maxConversationDBFiles
	maxConversationDBFiles = 3
	t.Cleanup(func() { maxConversationDBFiles = orig })

	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	callAt := now.Add(-15 * time.Minute)
	dirs := testPaths(t)
	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

	var ids []string
	// 6 cold DBs (exceeding maxConversationDBFiles=3) with modtime before since.
	for i := range 6 {
		id := fmt.Sprintf("resp-cold-db-%06d", i)
		ids = append(ids, id)
		name := fmt.Sprintf("aaa-cold-%02d", i)
		writeStep(t, cliDir, name, id, "gemini-4-neon", callAt, tokens{Input: 500, Output: 100})
		dbPath := filepath.Join(cliDir, "conversations", name+".db")
		coldTime := since.Add(-time.Duration(i+1) * time.Hour)
		if err := os.Chtimes(dbPath, coldTime, coldTime); err != nil {
			t.Fatal(err)
		}
	}

	// 3 active DBs within quota, lexicographically after the cold DBs.
	for i := range 3 {
		id := fmt.Sprintf("resp-hot-db-%06d", i)
		ids = append(ids, id)
		name := fmt.Sprintf("zzz-hot-%02d", i)
		writeStep(t, cliDir, name, id, "gemini-4-carbon", callAt.Add(time.Duration(i)*time.Second), tokens{Input: 1000, Output: 200})
		dbPath := filepath.Join(cliDir, "conversations", name+".db")
		hotTime := now.Add(-time.Duration(30-i*5) * time.Minute)
		if err := os.Chtimes(dbPath, hotTime, hotTime); err != nil {
			t.Fatal(err)
		}
	}
	writeLog(t, cliDir, account, ids...)

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if len(calls) != 3 {
		t.Fatalf("expected all 3 active DBs to be collected despite 6 cold DBs, got %d (%+v)", len(calls), calls)
	}
	if skips["db-limit"] != 0 {
		t.Fatalf("expected cold DBs not to consume quota (skips[db-limit]=0), got %+v", skips)
	}
	for i := range 3 {
		id := fmt.Sprintf("resp-hot-db-%06d", i)
		if _, ok := calls[id]; !ok {
			t.Fatalf("expected active call %s to be collected, got %+v", id, calls)
		}
	}

	// Now add 2 more active DBs so there are 5 active DBs with cap=3:
	// - zzz-hot-03 has newer .db mtime (now - 4m)
	// - zzz-hot-04 has older .db mtime (now - 50m) but newest -wal mtime (now - 1m)
	id3 := "resp-hot-db-000003"
	id4 := "resp-hot-db-000004"
	ids = append(ids, id3, id4)
	writeStep(t, cliDir, "zzz-hot-03", id3, "gemini-4-helium", callAt.Add(10*time.Second), tokens{Input: 1100, Output: 210})
	db3 := filepath.Join(cliDir, "conversations", "zzz-hot-03.db")
	t3 := now.Add(-4 * time.Minute)
	if err := os.Chtimes(db3, t3, t3); err != nil {
		t.Fatal(err)
	}

	writeStep(t, cliDir, "zzz-hot-04", id4, "gemini-4-argon", callAt.Add(11*time.Second), tokens{Input: 1200, Output: 220})
	db4 := filepath.Join(cliDir, "conversations", "zzz-hot-04.db")
	t4Old := now.Add(-50 * time.Minute)
	if err := os.Chtimes(db4, t4Old, t4Old); err != nil {
		t.Fatal(err)
	}
	wal4 := db4 + "-wal"
	if err := os.WriteFile(wal4, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t4Wal := now.Add(-1 * time.Minute)
	if err := os.Chtimes(wal4, t4Wal, t4Wal); err != nil {
		t.Fatal(err)
	}
	writeLog(t, cliDir, account, ids...)

	calls, skips = dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if skips["db-limit"] != 2 {
		t.Fatalf("expected skips[db-limit]=2 for 5 active DBs with cap=3, got %+v", skips)
	}
	// Newest 3 active DBs: zzz-hot-04 (now-1m via -wal), zzz-hot-03 (now-4m), zzz-hot-02 (now-20m).
	for _, want := range []string{id4, id3, "resp-hot-db-000002"} {
		if _, ok := calls[want]; !ok {
			t.Fatalf("expected newest active call %s to be retained, got %+v", want, calls)
		}
	}
	for _, dropped := range []string{"resp-hot-db-000000", "resp-hot-db-000001"} {
		if _, ok := calls[dropped]; ok {
			t.Fatalf("expected older active call %s to be dropped by db-limit, got %+v", dropped, calls)
		}
	}
}

func TestEvidencePreQuotaStatErrorReportedAndDoesNotConsumeDBQuota(t *testing.T) {
	globalStepDBCache.clear()
	origCap := maxConversationDBFiles
	maxConversationDBFiles = 2
	t.Cleanup(func() { maxConversationDBFiles = origCap })

	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	callAt := now.Add(-10 * time.Minute)
	dirs := testPaths(t)
	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")

	writeStep(t, cliDir, "aaa-bad-sidecar", "resp-bad-sidecar-0001", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "bbb-good-01", "resp-good-sidecar-0002", "gemini-4-neon", callAt.Add(time.Second), tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "ccc-good-02", "resp-good-sidecar-0003", "gemini-4-neon", callAt.Add(2*time.Second), tokens{Input: 1000, Output: 200})
	writeLog(t, cliDir, account, "resp-bad-sidecar-0001", "resp-good-sidecar-0002", "resp-good-sidecar-0003")

	badDB := filepath.Join(cliDir, "conversations", "aaa-bad-sidecar.db")
	// Try creating a real symlinked -wal sidecar; if unavailable (e.g. Windows without
	// symlink privilege), inject errStepDBNotRegular via statStepDBFn for the bad DB.
	walTarget := filepath.Join(t.TempDir(), "target-wal")
	if err := os.WriteFile(walTarget, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(walTarget, badDB+"-wal"); err != nil {
		origStat := statStepDBFn
		t.Cleanup(func() { statStepDBFn = origStat })
		statStepDBFn = func(path string) (stepDBFingerprint, time.Time, error) {
			if filepath.Clean(path) == filepath.Clean(badDB) {
				return stepDBFingerprint{}, time.Time{}, errStepDBNotRegular
			}
			return origStat(path)
		}
	}

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
	if skips["db-read-error"] != 1 {
		t.Fatalf("expected skips[db-read-error]=1 for invalid sidecar, got %+v", skips)
	}
	if skips["db-limit"] != 0 {
		t.Fatalf("expected stat error not to consume DB quota (skips[db-limit]=0), got %+v", skips)
	}
	if len(calls) != 2 {
		t.Fatalf("expected both valid active DBs collected, got %+v", calls)
	}
}

func TestEvidenceCrossAccountSecurityChecksDeterministicUnderLatestModOrder(t *testing.T) {
	globalStepDBCache.clear()
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	callAt := now.Add(-15 * time.Minute)
	dirs := testPaths(t)

	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	acpDir := filepath.Join(dirs.home, ".gemini", "antigravity-acp")

	// 1. Valid call owned by cliDir.
	// 2. Foreign-owner call: logged in acpDir, but DB placed in cliDir.
	// 3. Unverified call: no log entry anywhere.
	// 4. Conflicting duplicate: same ID in two DBs in cliDir with different token counts.
	writeLog(t, cliDir, account, "resp-sec-valid-0001", "resp-sec-conflict-0004")
	writeLog(t, acpDir, account, "resp-sec-foreign-0002")

	writeStep(t, cliDir, "conv-valid", "resp-sec-valid-0001", "gemini-4-neon", callAt, tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "conv-foreign", "resp-sec-foreign-0002", "gemini-4-neon", callAt.Add(time.Second), tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "conv-unverified", "resp-sec-unverified-0003", "gemini-4-neon", callAt.Add(2*time.Second), tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "conv-conflict-a", "resp-sec-conflict-0004", "gemini-4-neon", callAt.Add(3*time.Second), tokens{Input: 1000, Output: 200})
	writeStep(t, cliDir, "conv-conflict-b", "resp-sec-conflict-0004", "gemini-4-neon", callAt.Add(3*time.Second), tokens{Input: 9999, Output: 200})

	// Reverse mtime order between conflict-a and conflict-b and verify identical security outcomes.
	conflictA := filepath.Join(cliDir, "conversations", "conv-conflict-a.db")
	conflictB := filepath.Join(cliDir, "conversations", "conv-conflict-b.db")
	for i, order := range [][2]time.Time{
		{now.Add(-2 * time.Minute), now.Add(-5 * time.Minute)},
		{now.Add(-5 * time.Minute), now.Add(-2 * time.Minute)},
	} {
		if err := os.Chtimes(conflictA, order[0], order[0]); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(conflictB, order[1], order[1]); err != nil {
			t.Fatal(err)
		}
		calls, skips, rejected := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if len(calls) != 1 || calls["resp-sec-valid-0001"].Model != "gemini-4-neon" {
			t.Fatalf("order %d: expected only resp-sec-valid-0001, got %+v", i, calls)
		}
		if skips["foreign-owner"] != 1 || skips["unverified-conversation"] != 1 || skips["conflicting-duplicate"] != 1 {
			t.Fatalf("order %d: expected foreign-owner=1, unverified-conversation=1, conflicting-duplicate=1, got %+v", i, skips)
		}
		if !rejected["resp-sec-foreign-0002"] || !rejected["resp-sec-conflict-0004"] {
			t.Fatalf("order %d: expected foreign and conflicting IDs rejected, got %+v", i, rejected)
		}
	}
}
