package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectClipsEarlyResetPriorWindowAndDropsUnclippedCache(t *testing.T) {
	dirs := testPaths(t)
	now := time.Now().Truncate(time.Millisecond)

	// Old cycle: [priorStart, priorEnd] = 7 days.
	// Early reset occurs 1 day ago (nextReset = now + 6 days), while priorEnd = now + 3 days,
	// so current = nextReset - week = now - 1 day < priorEnd, and current + 5m < now.
	priorEnd := now.Add(3 * 24 * time.Hour).UnixMilli()
	priorStart := priorEnd - week
	nextReset := now.Add(6 * 24 * time.Hour).UnixMilli()
	current := nextReset - week
	if !(current > priorStart && current < priorEnd) {
		t.Fatalf("test fixture invariant violated: priorStart=%d current=%d priorEnd=%d", priorStart, current, priorEnd)
	}

	grant := testPermit(now)
	grant.From = priorStart - 1000
	member := membership{redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)}}

	prices := loadPrices(dirs.cache)
	// Call strictly inside [priorStart, current): belongs to clipped old window.
	oldTailCall := call{
		ID:     "resp-old-tail",
		Model:  "gemini-4-neon-d",
		At:     time.UnixMilli(current).Add(-10 * time.Minute),
		tokens: tokens{Input: 100000, Output: 10000},
	}
	// Call at >= current: belongs to new cycle only, must NOT leak into clipped old window.
	newCycleCall := call{
		ID:     "resp-new-cycle",
		Model:  "gemini-4-neon-d",
		At:     time.UnixMilli(current).Add(5 * time.Minute),
		tokens: tokens{Input: 200000, Output: 20000},
	}
	var wantOldTail, wantNewCycle, inflatedCache amount
	wantOldTail.add(oldTailCall, prices)
	wantNewCycle.add(newCycleCall, prices)
	// Simulate an unclipped cached 7-day amount that is larger than wantOldTail (e.g. had extra spend).
	inflatedCache.add(oldTailCall, prices)
	inflatedCache.add(newCycleCall, prices)
	if wantOldTail.total() <= 0 || inflatedCache.total() <= wantOldTail.total() {
		t.Fatalf("unexpected fixture amounts: old=%v inflated=%v", wantOldTail, inflatedCache)
	}

	book := dirs.loadBook(member)
	book.Pools["Gemini"] = []bookWindow{{Start: priorStart, End: priorEnd, amount: inflatedCache}}
	dirs.saveBook(book)

	pools := []reading{{
		Pool:   "Gemini",
		Read:   now.UnixMilli(),
		Reset:  nextReset,
		Used:   12,
		Models: []string{familyID(oldTailCall.Model)},
	}}
	calls := map[string]call{
		oldTailCall.ID:  oldTailCall,
		newCycleCall.ID: newCycleCall,
	}

	report, _, err := dirs.collect(member, account, pools, calls, dirs.loadBook(member), now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if !snapshotValid(report) || !grant.accepts(report) {
		t.Fatalf("clipped snapshot failed server validation: %+v", report)
	}
	if len(report.Windows) != 1 || len(report.Windows[0].Previous) != 1 {
		t.Fatalf("expected 1 window with 1 clipped previous window, got %+v", report.Windows)
	}
	line := report.Windows[0]
	prev := line.Previous[0]
	if prev.Start != priorStart || prev.End != current {
		t.Fatalf("clipped previous bounds mismatch: got [%d, %d], want [%d, %d]", prev.Start, prev.End, priorStart, current)
	}
	if math.Abs(prev.total()-wantOldTail.total()) > 1e-9 {
		t.Fatalf("clipped previous amount reused cache or leaked new-cycle call: got %.6f, want %.6f (inflated cache=%.6f)",
			prev.total(), wantOldTail.total(), inflatedCache.total())
	}
	if math.Abs(line.total()-wantNewCycle.total()) > 1e-9 {
		t.Fatalf("new cycle amount mismatch: got %.6f, want %.6f", line.total(), wantNewCycle.total())
	}

	// Verify book.update retains the clipped window and replaces the superseded unclipped window.
	book = dirs.loadBook(member)
	book.update(report)
	dirs.saveBook(book)
	reloaded := dirs.loadBook(member)
	var sawClipped, sawUnclipped bool
	for _, w := range reloaded.Pools["Gemini"] {
		if w.Start == priorStart && w.End == current {
			sawClipped = true
			if math.Abs(w.amount.total()-wantOldTail.total()) > 1e-9 {
				t.Fatalf("saved clipped window amount mismatch: got %.6f, want %.6f", w.amount.total(), wantOldTail.total())
			}
		}
		if w.Start == priorStart && w.End == priorEnd {
			sawUnclipped = true
		}
	}
	if !sawClipped || sawUnclipped {
		t.Fatalf("expected clipped window retained and unclipped superseded window pruned, got %+v", reloaded.Pools["Gemini"])
	}

	// On a subsequent collection even if oldTailCall is no longer in live calls,
	// the saved clipped window amount is preserved without resurrecting inflatedCache.
	report2, _, err := dirs.collect(member, account, pools, map[string]call{newCycleCall.ID: newCycleCall}, reloaded, now)
	if err != nil {
		t.Fatalf("second collect failed: %v", err)
	}
	if len(report2.Windows) != 1 || len(report2.Windows[0].Previous) != 1 {
		t.Fatalf("expected clipped previous window carried on subsequent report, got %+v", report2.Windows)
	}
	prev2 := report2.Windows[0].Previous[0]
	if prev2.Start != priorStart || prev2.End != current || math.Abs(prev2.total()-wantOldTail.total()) > 1e-9 {
		t.Fatalf("subsequent report clipped window mismatch: got %+v, want [%d,%d] %.6f", prev2, priorStart, current, wantOldTail.total())
	}
}

func TestCollectEarlyResetMatchesServerArchiveAndPermitBounds(t *testing.T) {
	dirs := testPaths(t)
	now := time.Now().Truncate(time.Millisecond)

	// Mirror magpie-plus/internal/family/weekly.go advance() archive computation:
	//   past.Start = cycle.Reset - week
	//   past.End   = min(cycle.Reset, next.Reset - week)
	// and backfill matching condition:
	//   past.Start == closed.Start && past.End == closed.End
	cycleReset := now.Add(2 * 24 * time.Hour).UnixMilli()
	nextReset := now.Add(6 * 24 * time.Hour).UnixMilli()
	serverArchiveStart := cycleReset - week
	serverArchiveEnd := min(cycleReset, nextReset-week)

	grant := testPermit(now)
	grant.From = serverArchiveStart - 1000
	member := membership{redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)}}

	tailCall := call{
		ID:     "resp-tail-e2e",
		Model:  "gemini-4-carbon-d",
		At:     time.UnixMilli(serverArchiveEnd).Add(-time.Minute),
		tokens: tokens{Input: 300000, Output: 100000, Read: 150000},
	}
	pools := []reading{{
		Pool:   "Gemini",
		Read:   now.UnixMilli(),
		Reset:  nextReset,
		Used:   5,
		Models: []string{familyID(tailCall.Model)},
	}}
	book := &bookFile{
		Binding: digest(member.Upload),
		Pools: map[string][]bookWindow{
			"Gemini": {{Start: cycleReset - week, End: cycleReset}},
		},
	}
	report, _, err := dirs.collect(member, account, pools, map[string]call{tailCall.ID: tailCall}, book, now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if !snapshotValid(report) || !grant.accepts(report) {
		t.Fatalf("snapshot invalid: %+v", report)
	}
	if len(report.Windows) != 1 || len(report.Windows[0].Previous) != 1 {
		t.Fatalf("expected 1 previous window, got %+v", report.Windows)
	}
	got := report.Windows[0].Previous[0]
	if got.Start != serverArchiveStart || got.End != serverArchiveEnd {
		t.Fatalf("client clipped window [%d, %d] does not match server archive [%d, %d]",
			got.Start, got.End, serverArchiveStart, serverArchiveEnd)
	}

	// Permit usageFrom boundary: if prior.Start < member.Permit.usageFrom(), clipped window must be excluded.
	restrictedGrant := grant
	restrictedGrant.From = serverArchiveStart + 1
	restrictedMember := membership{redemption: redemption{Permit: restrictedGrant, Upload: strings.Repeat("e", 64)}}
	newCall := call{
		ID:     "resp-new-only",
		Model:  "gemini-4-carbon-d",
		At:     time.UnixMilli(serverArchiveEnd).Add(time.Minute),
		tokens: tokens{Input: 100000, Output: 10000},
	}
	reportRestricted, _, err := dirs.collect(restrictedMember, account, pools, map[string]call{tailCall.ID: tailCall, newCall.ID: newCall}, book, now)
	if err != nil {
		t.Fatalf("restricted collect failed: %v", err)
	}
	if len(reportRestricted.Windows) != 1 || len(reportRestricted.Windows[0].Previous) != 0 {
		t.Fatalf("expected prior window before usageFrom to be excluded, got %+v", reportRestricted.Windows)
	}
}

func TestConflictingDuplicatePurgedFromVerifiedCallsLedgerAndReadOnly(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	const conflictID = "resp-conflict-dup-001"
	const cleanID = "resp-clean-keep-00001"
	tConflict := now.Add(-10 * time.Minute)
	tClean := now.Add(-6 * time.Minute)

	// Seed verified-calls.json with both the soon-to-be-conflicting ID and a clean persisted ID.
	seed := map[string]call{
		conflictID: {
			ID:     conflictID,
			Model:  "gemini-4-neon-d",
			At:     tConflict,
			tokens: tokens{Input: 100000, Output: 10000},
		},
		cleanID: {
			ID:     cleanID,
			Model:  "gemini-4-carbon",
			At:     tClean,
			tokens: tokens{Input: 50000, Output: 5000},
		},
	}
	dirs.mergeAndPersistVerifiedCalls(account, seed, nil, now.Add(-time.Hour), now)

	// Create two conversation DBs under the same CLI source that disagree on conflictID's model/tokens.
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, conflictID)
	writeStep(t, cli, "cli-conv-a", conflictID, "gemini-4-neon-d", tConflict, tokens{Input: 100000, Output: 10000})
	writeStep(t, cli, "cli-conv-b", conflictID, "gemini-4-carbon-d", tConflict, tokens{Input: 999999, Output: 99999})

	live, skips, conflictedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if skips["conflicting-duplicate"] == 0 {
		t.Fatalf("expected conflicting-duplicate skip recorded, got skips=%v", skips)
	}
	if !conflictedIDs[conflictID] {
		t.Fatalf("expected %q in conflictedIDs, got %+v", conflictID, conflictedIDs)
	}
	if _, ok := live[conflictID]; ok {
		t.Fatalf("conflicted ID %q must not be in live evidence", conflictID)
	}

	// 1. mergeVerifiedCallsReadOnly must exclude conflictID without modifying verified-calls.json on disk.
	ledgerPath := filepath.Join(dirs.data, verifiedCallsFile)
	beforeBytes, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("read ledger before read-only merge: %v", err)
	}
	readOnly := dirs.mergeVerifiedCallsReadOnly(account, live, conflictedIDs, now.Add(-time.Hour), now)
	if _, resurrected := readOnly[conflictID]; resurrected {
		t.Fatalf("mergeVerifiedCallsReadOnly resurrected conflicted ID %q: %+v", conflictID, readOnly)
	}
	if _, ok := readOnly[cleanID]; !ok {
		t.Fatalf("mergeVerifiedCallsReadOnly dropped non-conflicted ID %q: %+v", cleanID, readOnly)
	}
	afterReadOnlyBytes, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("read ledger after read-only merge: %v", err)
	}
	if string(beforeBytes) != string(afterReadOnlyBytes) {
		t.Fatalf("mergeVerifiedCallsReadOnly modified verified-calls.json on disk")
	}

	// 2. mergeAndPersistVerifiedCalls must exclude conflictID AND delete it from verified-calls.json on disk.
	merged := dirs.mergeAndPersistVerifiedCalls(account, live, conflictedIDs, now.Add(-time.Hour), now)
	if _, resurrected := merged[conflictID]; resurrected {
		t.Fatalf("mergeAndPersistVerifiedCalls resurrected conflicted ID %q: %+v", conflictID, merged)
	}
	if _, ok := merged[cleanID]; !ok {
		t.Fatalf("mergeAndPersistVerifiedCalls dropped non-conflicted ID %q: %+v", cleanID, merged)
	}

	book, loaded := dirs.loadVerifiedCalls()
	if !loaded {
		t.Fatal("expected verified-calls.json to remain present after conflict cleanup")
	}
	if _, stillOnDisk := book.Calls[conflictID]; stillOnDisk {
		t.Fatalf("conflicted ID %q was not deleted from verified-calls.json on disk: %+v", conflictID, book.Calls)
	}
	if _, ok := book.Calls[cleanID]; !ok {
		t.Fatalf("non-conflicted ID %q missing from verified-calls.json on disk: %+v", cleanID, book.Calls)
	}
}
