package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerifiedCallsLedgerPersistsCLIAndDesktopZeroPII(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "resp-cli-persist-0001")
	writeStep(t, cli, "cli-conv", "resp-cli-persist-0001", "gemini-4-carbon", now.Add(-12*time.Minute), tokens{Input: 300000, Output: 100000, Read: 150000})

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	tDesk := now.Add(-8 * time.Minute)
	writeDesktopLog(t, dirs, desktopResponseLine(tDesk.Add(200*time.Millisecond), "resp-desk-persist-001"))
	writeStep(t, desktop, "desk-conv", "resp-desk-persist-001", "gemini-4-carbon", tDesk, tokens{Input: 380000, Output: 100000, Read: 250000})

	live, _, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(live) != 2 {
		t.Fatalf("expected 2 live verified calls (CLI+Desktop), got %d", len(live))
	}
	merged := dirs.mergeAndPersistVerifiedCalls(account, live, rejectedIDs, now.Add(-time.Hour), now)
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged calls, got %d", len(merged))
	}

	raw, err := os.ReadFile(filepath.Join(dirs.data, verifiedCallsFile))
	if err != nil {
		t.Fatalf("verified-calls.json not written: %v", err)
	}
	// On raw ciphertext (e.g. Windows DPAPI), check only multi-byte plaintext PII/path
	// substrings because single-byte characters like '@' (0x40) appear randomly in ciphertext.
	rawText := string(raw)
	for _, forbidden := range []string{account, dirs.home, dirs.roaming, "conversations", "cli-conv", "desk-conv", "DesktopRoot"} {
		if strings.Contains(rawText, forbidden) {
			t.Fatalf("verified-calls.json raw bytes leaked forbidden string %q", forbidden)
		}
	}
	// Unseal and enforce full character/structure-level zero-PII checks on the plaintext JSON.
	plain, err := dirs.unseal(verifiedCallsFile, raw)
	if err != nil {
		t.Fatalf("failed to unseal verified-calls.json: %v", err)
	}
	if !json.Valid(plain) {
		t.Fatalf("unsealed verified-calls.json is not valid JSON: %s", string(plain))
	}
	text := string(plain)
	for _, forbidden := range []string{"@", account, dirs.home, dirs.roaming, "conversations", "cli-conv", "desk-conv", "DesktopRoot", "Began", "End"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("verified-calls.json plaintext leaked forbidden string %q: %s", forbidden, text)
		}
	}

	book, loaded := dirs.loadVerifiedCalls()
	if !loaded {
		t.Fatal("failed to load verified-calls.json via dirs.loadVerifiedCalls")
	}
	if book.Login != verifiedCallsBinding(account) {
		t.Fatalf("unexpected login binding: got %q want %q", book.Login, verifiedCallsBinding(account))
	}
	if len(book.Calls) != 2 {
		t.Fatalf("expected 2 persisted calls, got %d", len(book.Calls))
	}
	if got := book.Calls["resp-cli-persist-0001"]; got.ID != "resp-cli-persist-0001" || got.Model != "gemini-4-carbon" || got.Input != 300000 || got.Output != 100000 || got.Read != 150000 {
		t.Fatalf("unexpected persisted CLI call: %+v", got)
	}
	if got := book.Calls["resp-desk-persist-001"]; got.ID != "resp-desk-persist-001" || got.Model != "gemini-4-carbon" || got.Input != 380000 || got.Output != 100000 || got.Read != 250000 {
		t.Fatalf("unexpected persisted Desktop call: %+v", got)
	}
}

func TestDeleteSessionPreservesSpendExact680(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	// Session A: exact $8.075 (gemini-4-carbon: 300k*10 + 100k*50 + 150k*0.5 / 1e6 = 3.00 + 5.00 + 0.075)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "resp-session-a-000001")
	writeStep(t, cli, "session-a", "resp-session-a-000001", "gemini-4-carbon", now.Add(-15*time.Minute), tokens{Input: 300000, Output: 100000, Read: 150000})

	st1 := dirs.syncRun(true)
	if st1.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("first sync failed: %+v uploads=%d", st1, len(family.uploads))
	}
	usd1 := family.uploads[0].Windows[0].total()
	if math.Abs(usd1-8.075) > 1e-9 {
		t.Fatalf("first upload spend: got %.6f, want 8.075000", usd1)
	}

	// Delete Session A .db and .log completely from disk.
	if err := os.Remove(filepath.Join(cli, "conversations", "session-a.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cli, "log", "acp-server-20261218_090522-7340.log")); err != nil {
		t.Fatal(err)
	}

	// Add Session B: exact $8.925 (gemini-4-carbon: 380k*10 + 100k*50 + 250k*0.5 / 1e6 = 3.80 + 5.00 + 0.125)
	writeLog(t, cli, account, "resp-session-b-000001")
	writeStep(t, cli, "session-b", "resp-session-b-000001", "gemini-4-carbon", now.Add(-5*time.Minute), tokens{Input: 380000, Output: 100000, Read: 250000})

	st2 := dirs.syncRun(true)
	if st2.State != "sent" || len(family.uploads) != 2 {
		t.Fatalf("second sync after deleting session A failed: %+v uploads=%d", st2, len(family.uploads))
	}
	usd2 := family.uploads[1].Windows[0].total()
	if math.Abs(usd2-17.00) > 1e-9 {
		t.Fatalf("second upload spend after deleting Session A: got %.6f, want 17.000000 (lost %.6f)", usd2, 17.00-usd2)
	}

	// Third sync must not double count either Session A (persisted) or Session B (live + persisted).
	st3 := dirs.syncRun(true)
	if st3.State != "sent" || len(family.uploads) != 3 {
		t.Fatalf("third sync failed: %+v uploads=%d", st3, len(family.uploads))
	}
	usd3 := family.uploads[2].Windows[0].total()
	if math.Abs(usd3-17.00) > 1e-9 {
		t.Fatalf("third upload double counted: got %.6f, want 17.000000", usd3)
	}

	// Multi-step update on the same ResponseID overwrites cleanly with zero double counting.
	writeStep(t, cli, "session-b", "resp-session-b-000001", "gemini-4-carbon", now.Add(-4*time.Minute), tokens{Input: 405000, Output: 100000, Read: 250000})
	st4 := dirs.syncRun(true)
	if st4.State != "sent" || len(family.uploads) != 4 {
		t.Fatalf("fourth sync failed: %+v uploads=%d", st4, len(family.uploads))
	}
	// +25,000 input tokens on gemini-4-carbon = +$0.25 => $17.25 total
	usd4 := family.uploads[3].Windows[0].total()
	if math.Abs(usd4-17.25) > 1e-9 {
		t.Fatalf("same ResponseID update double counted or missed update: got %.6f, want 17.250000", usd4)
	}

	// Personal panel view also retains both deleted Session A and live Session B.
	panel := dirs.panelStatus()
	if len(panel.Personal) != 1 {
		t.Fatalf("expected 1 personal window, got %+v", panel.Personal)
	}
	var personalUSD float64
	for _, b := range panel.Personal[0].Buckets {
		personalUSD += b.USD
	}
	if math.Abs(personalUSD-17.25) > 1e-9 {
		t.Fatalf("personal panel lost deleted session spend: got %.6f, want 17.250000", personalUSD)
	}
}

func TestVerifiedCallsPersistedEvenWhenUploadOffline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)

	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	cacheQuota(t, dirs, now)

	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "resp-offline-a-000001")
	writeStep(t, cli, "offline-a", "resp-offline-a-000001", "gemini-4-carbon", now.Add(-10*time.Minute), tokens{Input: 300000, Output: 100000, Read: 150000})

	family.fail = true
	st := dirs.syncRun(true)
	if st.State != "offline" {
		t.Fatalf("expected offline state, got %+v", st)
	}
	book, loaded := dirs.loadVerifiedCalls()
	if !loaded || len(book.Calls) != 1 {
		t.Fatalf("expected verified-calls.json persisted before offline upload failure: loaded=%v calls=%d", loaded, len(book.Calls))
	}

	// Delete Session A .db/.log and clear pending so next sync must rely on verified-calls.json.
	if err := os.Remove(filepath.Join(cli, "conversations", "offline-a.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cli, "log", "acp-server-20261218_090522-7340.log")); err != nil {
		t.Fatal(err)
	}
	var saved stateData
	if err := dirs.load(stateFile, &saved); err != nil {
		t.Fatal(err)
	}
	saved.Pending = nil
	if err := dirs.save(stateFile, saved); err != nil {
		t.Fatal(err)
	}
	family.fail = false
	writeLog(t, cli, account, "resp-offline-b-000001")
	writeStep(t, cli, "offline-b", "resp-offline-b-000001", "gemini-4-carbon", now.Add(-3*time.Minute), tokens{Input: 380000, Output: 100000, Read: 250000})

	st2 := dirs.syncRun(true)
	if st2.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("recovery sync failed: %+v uploads=%d", st2, len(family.uploads))
	}
	if got := family.uploads[0].Windows[0].total(); math.Abs(got-17.00) > 1e-9 {
		t.Fatalf("expected $17.00 after offline persist + delete: got %.6f", got)
	}
}

func TestVerifiedCallsAccountIsolationStopAndJoinHistory(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	callA := map[string]call{
		"resp-acct-a-00000001": {
			ID:     "resp-acct-a-00000001",
			Model:  "gemini-4-carbon",
			At:     now.Add(-10 * time.Minute),
			tokens: tokens{Input: 300000, Output: 100000, Read: 150000},
		},
	}
	mergedA := dirs.mergeAndPersistVerifiedCalls(account, callA, nil, now.Add(-time.Hour), now)
	if len(mergedA) != 1 {
		t.Fatalf("expected 1 call for account A, got %d", len(mergedA))
	}

	// Switching login to account B must NEVER leak account A's calls, while
	// preserving account A's partition in the multi-account ledger.
	const otherAccount = "b@example.invalid"
	stubIdentity(t, otherAccount)
	readOnlyB := dirs.mergeVerifiedCallsReadOnly(otherAccount, nil, nil, now.Add(-time.Hour), now)
	if len(readOnlyB) != 0 {
		t.Fatalf("read-only merge leaked account A calls to account B: %+v", readOnlyB)
	}
	mergedB := dirs.mergeAndPersistVerifiedCalls(otherAccount, nil, nil, now.Add(-time.Hour), now)
	if len(mergedB) != 0 {
		t.Fatalf("account switch leaked account A calls to account B: %+v", mergedB)
	}
	book, loaded := dirs.loadVerifiedCalls()
	if !loaded || len(book.Calls) != 0 {
		t.Fatalf("expected empty calls for account B without leaking A: loaded=%v book=%+v", loaded, book)
	}
	if len(book.Accounts[verifiedCallsBinding(account)]) != 1 {
		t.Fatalf("switching to account B dropped account A's verified calls partition: %+v", book.Accounts)
	}

	// Re-populate for account A and test joinHistory preservation of both
	// same-account and foreign-account partitions.
	stubIdentity(t, account)
	dirs.mergeAndPersistVerifiedCalls(account, callA, nil, now.Add(-time.Hour), now)

	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)
	inviteA := server.URL + "#" + family.secret + family.permit.Code
	if _, err := dirs.join(inviteA, scope{CLI: true}); err != nil {
		t.Fatalf("join A failed: %v", err)
	}
	if book, ok := dirs.loadVerifiedCalls(); !ok || len(book.Calls) != 1 || book.Login != verifiedCallsBinding(account) {
		t.Fatalf("joinHistory dropped same-account verified-calls.json: ok=%v book=%+v", ok, book)
	}

	// Joining when verified-calls.json belongs to a foreign account must preserve
	// the foreign account's partition without leaking it to account A.
	foreignBook := verifiedCallBook{
		Login: verifiedCallsBinding(otherAccount),
		Calls: callA,
	}
	if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
		t.Fatal(err)
	}
	if _, err := dirs.join(inviteA, scope{CLI: true}); err != nil {
		t.Fatalf("join A with foreign ledger failed: %v", err)
	}
	if book, ok := dirs.loadVerifiedCalls(); !ok || len(book.Calls) != 0 || len(book.Accounts[verifiedCallsBinding(otherAccount)]) != 1 {
		t.Fatalf("joinHistory failed to preserve foreign partition safely: ok=%v book=%+v", ok, book)
	}

	// Re-populate and verify stop --consent removes verified-calls.json.
	dirs.mergeAndPersistVerifiedCalls(account, callA, nil, now.Add(-time.Hour), now)
	if _, err := os.Stat(filepath.Join(dirs.data, verifiedCallsFile)); err != nil {
		t.Fatalf("expected verified-calls.json before stop: %v", err)
	}
	if st := dirs.stopWithConsent(true); st.State != "off" {
		t.Fatalf("stopWithConsent failed: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, verifiedCallsFile)); !os.IsNotExist(err) {
		t.Fatalf("stop --consent did not remove verified-calls.json: err=%v", err)
	}
}

func TestVerifiedCallsRetention14DaysAndCapEviction(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	seed := verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: map[string]call{
			"resp-expired-15d": {
				ID:     "resp-expired-15d",
				Model:  "gemini-4-carbon",
				At:     now.Add(-15 * 24 * time.Hour),
				tokens: tokens{Input: 1000, Output: 500},
			},
			"resp-kept-13d": {
				ID:     "resp-kept-13d",
				Model:  "gemini-4-carbon",
				At:     now.Add(-13 * 24 * time.Hour),
				tokens: tokens{Input: 2000, Output: 500},
			},
			"resp-current-1h": {
				ID:     "resp-current-1h",
				Model:  "gemini-4-carbon",
				At:     now.Add(-time.Hour),
				tokens: tokens{Input: 3000, Output: 500},
			},
		},
	}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, seed); err != nil {
		t.Fatal(err)
	}

	since := now.Add(-7 * 24 * time.Hour)
	merged := dirs.mergeAndPersistVerifiedCalls(account, nil, nil, since, now)
	if len(merged) != 1 || merged["resp-current-1h"].Input != 3000 {
		t.Fatalf("expected only current 7d call in merged output, got %+v", merged)
	}

	book, loaded := dirs.loadVerifiedCalls()
	if !loaded {
		t.Fatal("expected persisted ledger after pruning")
	}
	if _, expiredPresent := book.Calls["resp-expired-15d"]; expiredPresent {
		t.Fatal("15-day-old call was not pruned")
	}
	if _, kept13d := book.Calls["resp-kept-13d"]; !kept13d {
		t.Fatal("13-day-old call within 14-day retention was wrongly pruned")
	}
	if _, kept1h := book.Calls["resp-current-1h"]; !kept1h {
		t.Fatal("current call missing from ledger")
	}

	// Verify oldest-first eviction cap helper.
	many := map[string]call{
		"c1": {ID: "c1", At: now.Add(-5 * time.Hour)},
		"c2": {ID: "c2", At: now.Add(-4 * time.Hour)},
		"c3": {ID: "c3", At: now.Add(-3 * time.Hour)},
		"c4": {ID: "c4", At: now.Add(-2 * time.Hour)},
	}
	if !evictOldestVerifiedCalls(many, 2) || len(many) != 2 {
		t.Fatalf("evictOldestVerifiedCalls failed: %+v", many)
	}
	if _, ok := many["c3"]; !ok {
		t.Fatalf("expected c3 retained, got %+v", many)
	}
	if _, ok := many["c4"]; !ok {
		t.Fatalf("expected c4 retained, got %+v", many)
	}
}

func TestViewOnlyReadOnlyPersonalScanPreservesDeletedSessionFromLedger(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		t.Fatal(err)
	}
	reset := now.Add(3 * 24 * time.Hour).Truncate(time.Second)
	rawUsage := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Carbon","buckets":[` +
		`{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.9,"reset_time":"` + reset.UTC().Format(time.RFC3339) + `"}]}]}}}`)
	prevUsage := usageSource
	usageSource = func(context.Context, paths) []byte { return rawUsage }
	t.Cleanup(func() { usageSource = prevUsage })

	// Persist a verified call for a session whose .db has already been deleted from disk.
	base := now.Truncate(5 * time.Minute).Add(-10 * time.Minute)
	dirs.mergeAndPersistVerifiedCalls(account, map[string]call{
		"resp-deleted-view-001": {
			ID:     "resp-deleted-view-001",
			Model:  "gemini-4-carbon",
			At:     base,
			tokens: tokens{Input: 300000, Output: 100000, Read: 150000},
		},
	}, nil, now.Add(-time.Hour), now)

	got := dirs.panelStatus()
	if got.Local.State != "view-only" || len(family.uploads) != 0 {
		t.Fatalf("unexpected view-only state/uploads: %+v uploads=%d", got.Local, len(family.uploads))
	}
	if len(got.Personal) != 1 || len(got.Personal[0].Buckets) != 1 || math.Abs(got.Personal[0].Buckets[0].USD-8.075) > 1e-9 {
		t.Fatalf("view-only personal scan lost deleted session from ledger: %+v", got.Personal)
	}
}

func TestUpgrade0413RecalculatesLegacyVerifiedCallsAndSurfacesUnknownModel(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	grant := testPermit(now)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("f", 64),
		},
	}

	// Pre-seed legacy verified-calls.json with the 5 previously unpriced model
	// variants plus 1 genuinely unknown future model.
	legacyCalls := map[string]call{
		"resp-legacy-hyd-tiered": {
			ID:     "resp-legacy-hyd-tiered",
			Model:  "gemini-4-hydrogen-tiered-high",
			At:     now.Add(-20 * time.Minute),
			tokens: tokens{Input: 1000000, Output: 100000, Read: 1000000}, // $1.50 + $0.75 + $0.075 = $2.325
		},
		"resp-legacy-orch-neon": {
			ID:     "resp-legacy-orch-neon",
			Model:  "gemini-pro-orchestrator-neon",
			At:     now.Add(-18 * time.Minute),
			tokens: tokens{Input: 1000000, Output: 100000, Read: 1000000}, // $3.00 + $1.50 + $0.15 = $4.65
		},
		"resp-legacy-worker-agy": {
			ID:     "resp-legacy-worker-agy",
			Model:  "gemini-flash-worker-agy",
			At:     now.Add(-16 * time.Minute),
			tokens: tokens{Input: 1000000, Output: 100000, Read: 1000000}, // $1.50 + $0.75 + $0.075 = $2.325
		},
		"resp-legacy-38-tiered": {
			ID:     "resp-legacy-38-tiered",
			Model:  "gemini-3.8-flash-tiered",
			At:     now.Add(-14 * time.Minute),
			tokens: tokens{Input: 1000000, Output: 100000, Read: 1000000}, // $1.50 + $0.75 + $0.15 = $2.40
		},
		"resp-legacy-argon-trial": {
			ID:     "resp-legacy-argon-trial",
			Model:  "gemini-4-argon-trial",
			At:     now.Add(-12 * time.Minute),
			tokens: tokens{Input: 1000000, Output: 100000, Read: 1000000}, // $4.00 + $2.00 + $0.20 = $6.20
		},
		"resp-legacy-future-x": {
			ID:     "resp-legacy-future-x",
			Model:  "gemini-future-x",
			At:     now.Add(-10 * time.Minute),
			tokens: tokens{Input: 500000, Output: 50000, Read: 200000}, // unpriced
		},
	}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: legacyCalls,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate server fallback pool (like dev_c38c4fd3 without local agy.exe):
	// all gemini-* calls match Gemini pool.
	pools := []reading{{
		Pool:           "Gemini",
		Read:           now.Add(-time.Minute).UnixMilli(),
		Reset:          now.Add(3 * 24 * time.Hour).UnixMilli(),
		Used:           26.2,
		ServerFallback: true,
	}}
	calls := dirs.mergeAndPersistVerifiedCalls(account, nil, nil, time.UnixMilli(grant.usageFrom()), now)
	if len(calls) != 6 {
		t.Fatalf("expected all 6 legacy verified calls loaded, got %d", len(calls))
	}
	report, _, err := dirs.collect(member, account, pools, calls, &bookFile{Pools: map[string][]bookWindow{}}, now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(report.Windows) != 1 {
		t.Fatalf("expected 1 window, got %+v", report.Windows)
	}
	line := report.Windows[0]

	// First 5 models must be fully priced:
	// 2.325 + 4.65 + 2.325 + 2.40 + 6.20 = $17.90
	const wantUSD = 17.90
	if math.Abs(line.total()-wantUSD) > 1e-9 {
		t.Fatalf("recalculated total USD: got %.6f, want %.6f (line=%+v)", line.total(), wantUSD, line)
	}
	// Only gemini-future-x remains unpriced.
	if line.Unpriced != 1 {
		t.Fatalf("expected only gemini-future-x unpriced (Unpriced=1), got %d (models=%+v)", line.Unpriced, line.Models)
	}
	byModel := map[string]modelAmount{}
	for _, m := range line.Models {
		byModel[m.Model] = m
	}
	for name, wantModelUSD := range map[string]float64{
		"gemini-4-hydrogen": 4.65, // tiered-high ($2.325) + worker-agy ($2.325)
		"gemini-4-neon":     4.65,
		"gemini-3.8-flash":  2.40,
		"gemini-4-argon":    6.20,
	} {
		m, ok := byModel[name]
		if !ok {
			t.Fatalf("missing recalculated model %q in models[]: %+v", name, line.Models)
		}
		if math.Abs(m.total()-wantModelUSD) > 1e-9 || m.Unpriced != 0 {
			t.Fatalf("model %q: got usd=%.6f unpriced=%d, want usd=%.6f unpriced=0", name, m.total(), m.Unpriced, wantModelUSD)
		}
	}
	futureKey := familyID("gemini-future-x") // deployment suffix -x strips to "gemini-future"
	if futureKey != "gemini-future" {
		t.Fatalf("unexpected normalized key for gemini-future-x: %q", futureKey)
	}
	future, ok := byModel[futureKey]
	if !ok {
		t.Fatalf("unknown model %q missing from models[]: %+v", futureKey, line.Models)
	}
	if future.total() != 0 || future.Unpriced != 1 || future.InputTokens != 500000 || future.OutputTokens != 50000 || future.CacheTokens != 200000 {
		t.Fatalf("unexpected %q entry: %+v", futureKey, future)
	}
	if !snapshotValid(report) || !grant.accepts(report) {
		t.Fatalf("recalculated snapshot rejected by server validation: %+v", report)
	}
}

func TestUpgrade0414RecalculatesLDDGemini4NeonControl182Calls(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	grant := testPermit(now)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("e", 64),
		},
	}

	// Simulate real LDD dev_c38c4fd3 verified-calls.json:
	// 182 calls of gemini-4-neon-control totaling:
	// inputTokens=1,989,034, outputTokens=440,194, cacheTokens=39,887,645
	// At gemini-4-neon rates ($3 / $15 / $0.15 per 1M):
	//   input  = 1,989,034 * 3    / 1e6 = $5.967102
	//   output =   440,194 * 15   / 1e6 = $6.602910
	//   cache  = 39,887,645 * 0.15 / 1e6 = $5.98314675
	//   total  = $18.55315875 (~$18.5531)
	const (
		totalCalls  = 182
		totalInput  = int64(1989034)
		totalOutput = int64(440194)
		totalCache  = int64(39887645)
	)
	lddCalls := make(map[string]call, totalCalls)
	for i := range totalCalls {
		in := totalInput / totalCalls
		out := totalOutput / totalCalls
		cache := totalCache / totalCalls
		if i == 0 {
			in += totalInput % totalCalls
			out += totalOutput % totalCalls
			cache += totalCache % totalCalls
		}
		id := "resp-ldd-neon-control-" + strings.Repeat("0", 4-len(string(rune('0'+i/100)))) + string([]byte{
			byte('0' + (i/100)%10),
			byte('0' + (i/10)%10),
			byte('0' + i%10),
		})
		lddCalls[id] = call{
			ID:     id,
			Model:  "gemini-4-neon-control",
			At:     now.Add(-time.Duration(i+1) * 10 * time.Second),
			tokens: tokens{Input: in, Output: out, Read: cache},
		}
	}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: lddCalls,
	}); err != nil {
		t.Fatal(err)
	}

	calls := dirs.mergeAndPersistVerifiedCalls(account, nil, nil, time.UnixMilli(grant.usageFrom()), now)
	if len(calls) != totalCalls {
		t.Fatalf("expected %d persisted LDD calls loaded, got %d", totalCalls, len(calls))
	}

	// Verify both ServerFallback pool (no local agy.exe, like dev_c38c4fd3)
	// and local agy.exe pool (explicit pool.Models from quotaDocument).
	localReadings := parseUsage(quotaDocument(now), account, grant, now.UnixMilli())
	localPools := choosePools(localReadings, grant, now.UnixMilli())
	poolCases := []struct {
		name  string
		pools []reading
	}{
		{
			name: "server-fallback",
			pools: []reading{{
				Pool:           "Gemini",
				Read:           now.Add(-time.Minute).UnixMilli(),
				Reset:          now.Add(3 * 24 * time.Hour).UnixMilli(),
				Used:           26.2,
				ServerFallback: true,
			}},
		},
		{
			name:  "local-agy-quota",
			pools: localPools,
		},
	}

	const (
		wantInput  = 5.967102
		wantOutput = 6.602910
		wantCache  = 5.98314675
		wantTotal  = wantInput + wantOutput + wantCache // 18.55315875
	)
	for _, tc := range poolCases {
		t.Run(tc.name, func(t *testing.T) {
			report, _, err := dirs.collect(member, account, tc.pools, calls, &bookFile{Pools: map[string][]bookWindow{}}, now)
			if err != nil {
				t.Fatalf("collect failed: %v", err)
			}
			if len(report.Windows) != 1 {
				t.Fatalf("expected 1 window, got %+v", report.Windows)
			}
			line := report.Windows[0]
			if line.Unpriced != 0 {
				t.Fatalf("expected Unpriced == 0, got %d (models=%+v)", line.Unpriced, line.Models)
			}
			if line.InputTokens != totalInput || line.OutputTokens != totalOutput || line.CacheTokens != totalCache {
				t.Fatalf("token totals mismatch: got (%d, %d, %d), want (%d, %d, %d)",
					line.InputTokens, line.OutputTokens, line.CacheTokens, totalInput, totalOutput, totalCache)
			}
			if math.Abs(line.Input-wantInput) > 1e-6 || math.Abs(line.Output-wantOutput) > 1e-6 ||
				math.Abs(line.Cache-wantCache) > 1e-6 || math.Abs(line.total()-wantTotal) > 1e-6 {
				t.Fatalf("USD mismatch: got in=%.6f out=%.6f cache=%.6f total=%.8f, want total=%.8f",
					line.Input, line.Output, line.Cache, line.total(), wantTotal)
			}
			if len(line.Models) != 1 || line.Models[0].Model != "gemini-4-neon" || line.Models[0].Unpriced != 0 {
				t.Fatalf("expected single priced gemini-4-neon model breakdown, got %+v", line.Models)
			}
			if !snapshotValid(report) || !grant.accepts(report) {
				t.Fatalf("recalculated snapshot rejected by server validation: %+v", report)
			}
		})
	}
}

func TestMergeAndPersistVerifiedCallsWaitsForLockAndErrorsOnTimeout(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	persisted := map[string]call{
		"resp-persisted-000001": {
			ID:     "resp-persisted-000001",
			Model:  "gemini-4-carbon",
			At:     now.Add(-20 * time.Minute),
			tokens: tokens{Input: 100000, Output: 20000},
		},
	}
	if _, err := dirs.mergeAndPersistVerifiedCallsWithErr(t.Context(), account, persisted, nil, now.Add(-time.Hour), now); err != nil {
		t.Fatalf("initial persist failed: %v", err)
	}

	live := map[string]call{
		"resp-live-00000000002": {
			ID:     "resp-live-00000000002",
			Model:  "gemini-4-carbon",
			At:     now.Add(-5 * time.Minute),
			tokens: tokens{Input: 50000, Output: 10000},
		},
	}

	// 1. Brief lock contention waits and merges both persisted and live calls.
	unlock, err := dirs.lockExclusive(t.Context(), verifiedCallsLockFile, time.Second)
	if err != nil {
		t.Fatalf("lockExclusive failed: %v", err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		unlock()
	}()
	merged, err := dirs.mergeAndPersistVerifiedCallsWithErr(t.Context(), account, live, nil, now.Add(-time.Hour), now)
	if err != nil {
		t.Fatalf("mergeAndPersistVerifiedCallsWithErr failed after brief contention: %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged calls (persisted+live), got %d (%+v)", len(merged), merged)
	}

	// 2. When lock is held past context deadline, must return error and NOT unmerged live calls.
	unlockHeld, err := dirs.lockExclusive(t.Context(), verifiedCallsLockFile, time.Second)
	if err != nil {
		t.Fatalf("lockExclusive failed: %v", err)
	}
	defer unlockHeld()

	shortCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	got, err := dirs.mergeAndPersistVerifiedCallsWithErr(shortCtx, account, live, nil, now.Add(-time.Hour), now)
	if err == nil {
		t.Fatalf("expected lock wait error, got nil with calls=%+v", got)
	}
	if got != nil {
		t.Fatalf("must not return unmerged live calls on lock error, got %+v", got)
	}
}

func TestUpgrade0416RecalculatesLegacyVerifiedCallsWithNewCarbonRates(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	grant := testPermit(now)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("e", 64),
		},
	}

	// Pre-seed a legacy verified-calls.json recorded before v0.4.16 (when
	// gemini-4-carbon was $12/$60/$0.60) containing
	// gemini-4-carbon, suffix variants, and an unchanged gemini-4-argon call.
	// Carbon totals: input=1,000,000 ($10), output=200,000 ($10), cache_read=2,000,000 ($1.00) => $21.00
	// Argon totals:  input=500,000 ($2),   output=100,000 ($2),   cache_read=1,000,000 ($0.20) => $4.20
	// Combined weekly total => $25.20 (was $29.40 at the v0.4.15 carbon price)
	legacyCalls := map[string]call{
		"resp-legacy-carbon-base": {
			ID:     "resp-legacy-carbon-base",
			Model:  "gemini-4-carbon",
			At:     now.Add(-25 * time.Minute),
			tokens: tokens{Input: 250000, Output: 50000, Read: 500000},
		},
		"resp-legacy-carbon-deploy": {
			ID:     "resp-legacy-carbon-deploy",
			Model:  "gemini-4-carbon-d",
			At:     now.Add(-20 * time.Minute),
			tokens: tokens{Input: 250000, Output: 50000, Read: 500000},
		},
		"resp-legacy-carbon-high": {
			ID:     "resp-legacy-carbon-high",
			Model:  "gemini-4-carbon-tiered-high",
			At:     now.Add(-15 * time.Minute),
			tokens: tokens{Input: 250000, Output: 50000, Read: 500000},
		},
		"resp-legacy-carbon-exp": {
			ID:     "resp-legacy-carbon-exp",
			Model:  "gemini-4-carbon-treatment-a-high",
			At:     now.Add(-10 * time.Minute),
			tokens: tokens{Input: 250000, Output: 50000, Read: 500000},
		},
		"resp-legacy-argon-base": {
			ID:     "resp-legacy-argon-base",
			Model:  "gemini-4-argon",
			At:     now.Add(-5 * time.Minute),
			tokens: tokens{Input: 500000, Output: 100000, Read: 1000000},
		},
	}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: legacyCalls,
	}); err != nil {
		t.Fatal(err)
	}

	calls := dirs.mergeAndPersistVerifiedCalls(account, nil, nil, time.UnixMilli(grant.usageFrom()), now)
	if len(calls) != 5 {
		t.Fatalf("expected 5 persisted legacy calls loaded, got %d", len(calls))
	}

	reset := now.Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)
	localDoc := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon, Gemini Argon, Gemini Helium, Gemini Hydrogen, Orchestrator (Carbon)","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.5,"reset_time":"` + reset + `"}]}]}}}`)
	localPools := choosePools(parseUsage(localDoc, account, grant, now.UnixMilli()), grant, now.UnixMilli())

	poolCases := []struct {
		name  string
		pools []reading
	}{
		{
			name: "server-fallback",
			pools: []reading{{
				Pool:           "Gemini",
				Read:           now.Add(-time.Minute).UnixMilli(),
				Reset:          now.Add(3 * 24 * time.Hour).UnixMilli(),
				Used:           50.0,
				ServerFallback: true,
			}},
		},
		{
			name:  "local-agy-quota",
			pools: localPools,
		},
	}

	const (
		wantInput     = 12.00 // 10.00 carbon + 2.00 argon
		wantOutput    = 12.00 // 10.00 carbon + 2.00 argon
		wantCache     = 1.20  // 1.00 carbon + 0.20 argon
		wantTotal     = 25.20
		wantCarbonUSD = 21.00
		wantArgonUSD  = 4.20
	)
	for _, tc := range poolCases {
		t.Run(tc.name, func(t *testing.T) {
			report, _, err := dirs.collect(member, account, tc.pools, calls, &bookFile{Pools: map[string][]bookWindow{}}, now)
			if err != nil {
				t.Fatalf("collect failed: %v", err)
			}
			if len(report.Windows) != 1 {
				t.Fatalf("expected 1 window, got %+v", report.Windows)
			}
			line := report.Windows[0]
			if line.Unpriced != 0 {
				t.Fatalf("expected Unpriced == 0, got %d (models=%+v)", line.Unpriced, line.Models)
			}
			if math.Abs(line.Input-wantInput) > 1e-9 || math.Abs(line.Output-wantOutput) > 1e-9 ||
				math.Abs(line.Cache-wantCache) > 1e-9 || math.Abs(line.total()-wantTotal) > 1e-9 {
				t.Fatalf("recalculated USD mismatch: got in=%.6f out=%.6f cache=%.6f total=%.6f, want total=%.6f",
					line.Input, line.Output, line.Cache, line.total(), wantTotal)
			}
			byModel := map[string]modelAmount{}
			for _, m := range line.Models {
				byModel[m.Model] = m
			}
			if len(byModel) != 2 {
				t.Fatalf("expected 2 normalized models (carbon + argon), got %+v", line.Models)
			}
			if m, ok := byModel["gemini-4-carbon"]; !ok || math.Abs(m.total()-wantCarbonUSD) > 1e-9 || m.Unpriced != 0 {
				t.Fatalf("gemini-4-carbon recalculated mismatch: ok=%v got=%+v want=%.2f", ok, m, wantCarbonUSD)
			}
			if m, ok := byModel["gemini-4-argon"]; !ok || math.Abs(m.total()-wantArgonUSD) > 1e-9 || m.Unpriced != 0 {
				t.Fatalf("gemini-4-argon recalculated mismatch: ok=%v got=%+v want=%.2f", ok, m, wantArgonUSD)
			}
			if !snapshotValid(report) || !grant.accepts(report) {
				t.Fatalf("recalculated snapshot rejected by server validation: %+v", report)
			}
		})
	}
}

func TestVerifiedCallsWriteAndPruneFailClosedOnLoadErrors(t *testing.T) {
	const otherAccount = "other@example.com"

	seedMultiAccountVerifiedCalls := func(t *testing.T, dirs paths, now time.Time) (string, []byte) {
		t.Helper()
		book := verifiedCallBook{
			Accounts: map[string]map[string]call{
				verifiedCallsBinding(account): {
					"resp-vc-seed-a": {
						ID:     "resp-vc-seed-a",
						Model:  "gemini-4-carbon",
						At:     now.Add(-10 * time.Minute).UTC(),
						tokens: tokens{Input: 100000, Output: 20000},
					},
				},
				verifiedCallsBinding(otherAccount): {
					"resp-vc-seed-b": {
						ID:     "resp-vc-seed-b",
						Model:  "gemini-4-carbon",
						At:     now.Add(-12 * time.Minute).UTC(),
						tokens: tokens{Input: 200000, Output: 40000},
					},
				},
			},
		}
		if err := dirs.saveVerifiedCallsUnlocked(book); err != nil {
			t.Fatalf("seed verified-calls.json: %v", err)
		}
		vcPath := filepath.Join(dirs.data, verifiedCallsFile)
		raw, err := os.ReadFile(vcPath)
		if err != nil {
			t.Fatalf("read seeded verified-calls.json: %v", err)
		}
		return vcPath, raw
	}

	makeLiveCall := func(id string, now time.Time) map[string]call {
		return map[string]call{
			id: {
				ID:     id,
				Model:  "gemini-4-carbon",
				At:     now.Add(-time.Minute).UTC(),
				tokens: tokens{Input: 50000, Output: 10000},
			},
		}
	}

	assertMergeAndPruneFailAndPreserveBytes := func(t *testing.T, dirs paths, vcPath string, wantBytes []byte, now time.Time) {
		t.Helper()
		if merged, err := dirs.mergeAndPersistVerifiedCallsWithErr(context.Background(), account, makeLiveCall("resp-vc-new", now), nil, now.Add(-time.Hour), now); err == nil || merged != nil {
			t.Fatalf("mergeAndPersistVerifiedCallsWithErr succeeded despite load error: merged=%+v err=%v", merged, err)
		}
		if err := dirs.pruneForeignVerifiedCallsUnlocked(account); err == nil {
			t.Fatal("pruneForeignVerifiedCallsUnlocked succeeded despite load error")
		}
		if wantBytes != nil {
			gotBytes, err := os.ReadFile(vcPath)
			if err != nil {
				t.Fatalf("verified-calls.json disappeared or became unreadable: %v", err)
			}
			if !bytes.Equal(wantBytes, gotBytes) {
				t.Fatal("verified-calls.json bytes were modified despite fail-closed load error")
			}
		}
	}

	t.Run("transient_keystore_outage_preserves_multi_account_history", func(t *testing.T) {
		setOutage := stubTransientKeyStoreOutage(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		vcPath, origBytes := seedMultiAccountVerifiedCalls(t, dirs, now)

		setOutage(true)
		assertMergeAndPruneFailAndPreserveBytes(t, dirs, vcPath, origBytes, now)
		setOutage(false)

		merged, err := dirs.mergeAndPersistVerifiedCallsWithErr(context.Background(), account, makeLiveCall("resp-vc-after-recovery", now), nil, now.Add(-time.Hour), now)
		if err != nil {
			t.Fatalf("mergeAndPersistVerifiedCallsWithErr after recovery failed: %v", err)
		}
		if len(merged) != 2 {
			t.Fatalf("expected 2 merged calls for account A after recovery, got %+v", merged)
		}
		book, _, _, err := dirs.loadVerifiedCallsUnlocked()
		if err != nil {
			t.Fatalf("loadVerifiedCallsUnlocked after recovery failed: %v", err)
		}
		if _, ok := book.Accounts[verifiedCallsBinding(account)]["resp-vc-seed-a"]; !ok {
			t.Fatal("account A seed call lost after transient outage")
		}
		if _, ok := book.Accounts[verifiedCallsBinding(account)]["resp-vc-after-recovery"]; !ok {
			t.Fatal("account A new call missing after recovery")
		}
		if _, ok := book.Accounts[verifiedCallsBinding(otherAccount)]["resp-vc-seed-b"]; !ok {
			t.Fatal("foreign account B seed call lost after transient outage")
		}
	})

	t.Run("corrupted_ciphertext_fails_closed_without_overwrite_or_delete", func(t *testing.T) {
		stubAuthenticatedSealer(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		vcPath, _ := seedMultiAccountVerifiedCalls(t, dirs, now)

		flipLastByte(t, vcPath)
		tamperedBytes, err := os.ReadFile(vcPath)
		if err != nil {
			t.Fatal(err)
		}
		assertMergeAndPruneFailAndPreserveBytes(t, dirs, vcPath, tamperedBytes, now)
	})

	t.Run("io_read_failure_fails_closed_without_overwrite_or_delete", func(t *testing.T) {
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			vcPath, origBytes := seedMultiAccountVerifiedCalls(t, dirs, now)

			if err := os.Chmod(vcPath, 0000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(vcPath, 0600) })

			assertMergeAndPruneFailAndPreserveBytes(t, dirs, vcPath, nil, now)

			if err := os.Chmod(vcPath, 0600); err != nil {
				t.Fatal(err)
			}
			afterBytes, err := os.ReadFile(vcPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(origBytes, afterBytes) {
				t.Fatal("verified-calls.json bytes changed after chmod 0000 read failure")
			}
		}

		// Cross-platform I/O read failure: file exceeding maxProtectedFileBytes.
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		vcPath := filepath.Join(dirs.data, verifiedCallsFile)
		oversized := bytes.Repeat([]byte("x"), maxProtectedFileBytes+16)
		if err := os.WriteFile(vcPath, oversized, 0600); err != nil {
			t.Fatal(err)
		}
		assertMergeAndPruneFailAndPreserveBytes(t, dirs, vcPath, oversized, now)
	})

	t.Run("empty_legacy_plaintext_returns_invalidStorage_and_fails_closed", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		vcPath := filepath.Join(dirs.data, verifiedCallsFile)
		emptyPlain := []byte("{}")
		if err := os.WriteFile(vcPath, emptyPlain, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := dirs.loadVerifiedCallsUnlocked(); !errors.Is(err, invalidStorage) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("loadVerifiedCallsUnlocked on empty legacy plaintext = %v, want invalidStorage", err)
		}
		assertMergeAndPruneFailAndPreserveBytes(t, dirs, vcPath, emptyPlain, now)
	})

	t.Run("concurrent_read_write_prune_with_transient_outage", func(t *testing.T) {
		setOutage := stubTransientKeyStoreOutage(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		seedMultiAccountVerifiedCalls(t, dirs, now)

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				setOutage(i%2 == 0)
				time.Sleep(time.Millisecond)
			}
			setOutage(false)
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_ = dirs.mergeVerifiedCallsReadOnlyContext(context.Background(), account, nil, nil, now.Add(-time.Hour), now)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_, _ = dirs.mergeAndPersistVerifiedCallsWithErr(context.Background(), account, makeLiveCall(fmt.Sprintf("resp-vc-conc-%d", i), now), nil, now.Add(-time.Hour), now)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_ = dirs.pruneForeignVerifiedCalls(account)
			}
		}()
		wg.Wait()
		setOutage(false)

		book, _, _, err := dirs.loadVerifiedCallsUnlocked()
		if err != nil {
			t.Fatalf("loadVerifiedCallsUnlocked after concurrent test failed: %v", err)
		}
		if _, ok := book.Accounts[verifiedCallsBinding(account)]["resp-vc-seed-a"]; !ok {
			t.Fatal("account A seed call lost during concurrent transient outages")
		}
		if _, ok := book.Accounts[verifiedCallsBinding(otherAccount)]["resp-vc-seed-b"]; !ok {
			t.Fatal("account B seed call lost during concurrent transient outages")
		}
	})
}

func TestLoadVerifiedCallsRespectsLockDuringMigration(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}

	const callID = "resp-loadvc-lock-0001"
	vcPath := filepath.Join(dirs.data, verifiedCallsFile)
	if err := writeJSON(vcPath, verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: map[string]call{
			callID: {
				ID:     callID,
				Model:  "gemini-4-carbon",
				At:     now.Add(-10 * time.Minute),
				tokens: tokens{Input: 42000, Output: 8000},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	origTimeout := stateLockTimeout
	stateLockTimeout = 60 * time.Millisecond
	t.Cleanup(func() { stateLockTimeout = origTimeout })

	// Hold a shared lock on verified-calls.lock so loadVerifiedCalls can read
	// under shared lock, but its exclusive lock upgrade for migration times out.
	unlockShared, err := dirs.lockShared(context.Background(), verifiedCallsLockFile, time.Second)
	if err != nil {
		t.Fatalf("lockShared failed: %v", err)
	}
	book, ok := dirs.loadVerifiedCalls()
	if !ok || len(book.Calls) != 1 || book.Calls[callID].Input != 42000 {
		unlockShared()
		t.Fatalf("expected in-memory read view when exclusive lock times out, ok=%v book=%+v", ok, book)
	}
	rawDuringShared, err := os.ReadFile(vcPath)
	if err != nil || !json.Valid(rawDuringShared) {
		unlockShared()
		t.Fatalf("loadVerifiedCalls performed lockless migration write while shared lock was held: err=%v", err)
	}
	unlockShared()

	// Once the shared lock is released, loadVerifiedCalls acquires the exclusive
	// lock and completes migration cleanly.
	book, ok = dirs.loadVerifiedCalls()
	if !ok || len(book.Calls) != 1 || book.Calls[callID].Input != 42000 {
		t.Fatalf("loadVerifiedCalls after lock release failed: ok=%v book=%+v", ok, book)
	}
	rawAfter, err := os.ReadFile(vcPath)
	if err != nil || json.Valid(rawAfter) {
		t.Fatalf("expected verified-calls.json encrypted after exclusive migration, err=%v", err)
	}
}
