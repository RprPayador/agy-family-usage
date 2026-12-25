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
