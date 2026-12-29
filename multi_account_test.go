package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type accountFakeFamily struct {
	*fakeFamily
	login string
}

func (f *accountFakeFamily) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/v1/redeem" {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.revoked {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if token != proof(f.secret, f.login) {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(rw).Encode(redemption{Permit: f.permit, Upload: f.upload})
		return
	}
	f.fakeFamily.ServeHTTP(rw, req)
}

func newFakeFamilyForAccount(now time.Time, login, _, secretSeed string) *accountFakeFamily {
	secret := digest(secretSeed + "-secret")
	salt := digest(secret)
	return &accountFakeFamily{
		login: login,
		fakeFamily: &fakeFamily{
			secret: secret,
			upload: digest(secretSeed + "-upload"),
			permit: permit{
				Salt:  salt,
				Code:  proof(salt, login)[:16],
				From:  now.Add(-time.Hour).UnixMilli(),
				Until: now.Add(24 * time.Hour).UnixMilli(),
			},
			sample: map[string]sample{},
		},
	}
}

func quotaDocumentFor(now time.Time, login string, remaining float64) []byte {
	reset := now.Add(3 * 24 * time.Hour).Truncate(time.Second).UTC().Format(time.RFC3339)
	return []byte(fmt.Sprintf(
		`{"status":"SUCCESS","account":"%s","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon, Gemini Helium, Gemini Hydrogen, Orchestrator (Neon), Orchestrator (Carbon)","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":%.2f,"reset_time":"%s"}]}]}}}`,
		login, remaining, reset,
	))
}

func writeCLILogFile(t *testing.T, appDir, filename, login string, responseIDs ...string) {
	t.Helper()
	folder := filepath.Join(appDir, "log")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	text := "I1218 09:05:20.275008       1 server_oauth.go:215] applyAuthResult: email=" + login + ", authMethod=consumer, quotaProject=\r\n"
	for _, responseID := range responseIDs {
		text += "I1218 09:05:22.330498    1855 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: trace-id ResponseID: " + responseID + "\r\n"
	}
	if err := os.WriteFile(filepath.Join(folder, filename), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMultiAccountSequentialJoinPreservesBothSlotsAndState(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-seq")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-seq")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		login := currentLogin.Load().(string)
		if login == acctA {
			return quotaDocumentFor(now, acctA, 0.70)
		}
		return quotaDocumentFor(now, acctB, 0.40)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeCLILogFile(t, cliDir, "acp-server-20261218_090522-1001.log", acctA, "resp-alice-000001")
	writeStep(t, cliDir, "conv-a", "resp-alice-000001", "gemini-4-carbon", now.Add(-15*time.Minute), tokens{Input: 200000, Output: 50000})

	// 1. Join and sync Account A.
	inviteA := srvA.URL + "#" + famA.secret + famA.permit.Code
	if st, err := dirs.join(inviteA, scope{CLI: true, Desktop: true}); err != nil || st.Server != srvA.URL {
		t.Fatalf("join A failed: st=%+v err=%v", st, err)
	}
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("sync A failed: %+v", st)
	}
	if len(famA.uploads) != 1 {
		t.Fatalf("expected 1 upload for A, got %d", len(famA.uploads))
	}

	// 2. Switch to Account B, join and sync.
	currentLogin.Store(acctB)
	writeCLILogFile(t, cliDir, "acp-server-20261218_090622-1002.log", acctB, "resp-bob-00000001")
	writeStep(t, cliDir, "conv-b", "resp-bob-00000001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 25000})

	inviteB := srvB.URL + "#" + famB.secret + famB.permit.Code
	if st, err := dirs.join(inviteB, scope{CLI: true, Desktop: true}); err != nil || st.Server != srvB.URL {
		t.Fatalf("join B failed: st=%+v err=%v", st, err)
	}
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("sync B failed: %+v", st)
	}
	if len(famB.uploads) != 1 {
		t.Fatalf("expected 1 upload for B, got %d", len(famB.uploads))
	}

	// 3. Verify both slots exist in membership.dat and A's state/history/verified-calls are intact.
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) != 2 {
		t.Fatalf("expected 2 membership slots, got len=%d err=%v", len(store.Slots), err)
	}
	slotKeyA := loginSlotKey(acctA)
	slotKeyB := loginSlotKey(acctB)
	slotA, okA := store.Slots[slotKeyA]
	slotB, okB := store.Slots[slotKeyB]
	if !okA || !okB || slotA.Member.Server != srvA.URL || slotB.Member.Server != srvB.URL {
		t.Fatalf("slot routing mismatch: okA=%v okB=%v", okA, okB)
	}

	// Switch back to Account A and confirm status, report, history, and verified calls are intact.
	currentLogin.Store(acctA)
	stA := dirs.currentStatus()
	if stA.Server != srvA.URL || stA.State != "sent" {
		t.Fatalf("expected A status preserved after B joined, got %+v", stA)
	}
	repA := dirs.readReport(true)
	if repA.Report == nil || repA.Local.Server != srvA.URL {
		t.Fatalf("expected valid report for A from srvA, got %+v", repA)
	}
	bookA := dirs.loadBookForSlot(slotA.Member, slotKeyA)
	if len(bookA.Pools["Gemini"]) == 0 {
		t.Fatalf("expected A's history window preserved, got %+v", bookA.Pools)
	}
	vc, ok := dirs.loadVerifiedCalls()
	if !ok || len(vc.Accounts[verifiedCallsBinding(acctA)]) != 1 || len(vc.Accounts[verifiedCallsBinding(acctB)]) != 1 {
		t.Fatalf("expected both A and B verified calls preserved, got ok=%v accounts=%+v", ok, vc.Accounts)
	}

	// 4. Verify zero raw email addresses appear in persisted JSON structures (except quota raw CLI output).
	for _, name := range []string{authorizationFile, stateFile, historyFile, verifiedCallsFile, personalFile} {
		raw, err := os.ReadFile(filepath.Join(dirs.data, name))
		if err != nil {
			continue
		}
		plain, err := dirs.unseal(name, raw)
		if err != nil {
			t.Fatalf("unseal %s: %v", name, err)
		}
		text := strings.ToLower(string(plain))
		if strings.Contains(text, acctA) || strings.Contains(text, acctB) {
			t.Fatalf("%s contains raw email address in decrypted JSON!", name)
		}
	}
}

func TestMultiAccountSwitchABCWithHooksDesktopLogsPanelAndSync(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"
	const acctC = "charlie@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-abc")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-abc")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), 0.60)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	// Join A and B.
	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}

	// Record desktop proof + verified call for A.
	currentLogin.Store(acctA)
	writeDesktopProfile(t, dirs, acctA)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-5*time.Minute), "resp-desk-a-000001"))
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs A: %v", err)
	}
	dirs.mergeAndPersistVerifiedCalls(acctA, map[string]call{
		"resp-vc-a-00000001": {ID: "resp-vc-a-00000001", Model: "gemini-4-carbon", At: now.Add(-5 * time.Minute), tokens: tokens{Input: 10000, Output: 2000}},
	}, nil, now.Add(-time.Hour), now)

	// Switch to B, record desktop proof + verified call + hook for B.
	currentLogin.Store(acctB)
	writeDesktopProfile(t, dirs, acctB)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-4*time.Minute), "resp-desk-b-000001"))
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs B: %v", err)
	}
	hookPayload, _ := json.Marshal(map[string]any{
		"conversationId":  "conv-hook-b",
		"transcriptPath":  filepath.Join(dirs.home, ".gemini", "antigravity", "brain", "conv-hook-b", ".system_generated", "logs", "transcript.jsonl"),
		"hookEventName":   "PreInvocation",
		"invocationNum":   1,
		"initialNumSteps": 0,
	})
	dirs.handleHookPayload(hookPayload, now)
	dirs.mergeAndPersistVerifiedCalls(acctB, map[string]call{
		"resp-vc-b-00000001": {ID: "resp-vc-b-00000001", Model: "gemini-4-neon-d", At: now.Add(-4 * time.Minute), tokens: tokens{Input: 15000, Output: 3000}},
	}, nil, now.Add(-time.Hour), now)

	// Switch to unbound C, fire hook, desktop log proofs, panel read, sync.
	currentLogin.Store(acctC)
	writeDesktopProfile(t, dirs, acctC)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-3*time.Minute), "resp-desk-c-000001"))
	dirs.handleHookPayload(hookPayload, now)
	_ = dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{})
	repC := dirs.readReport(true)
	if repC.Report != nil || repC.ReportState != "identity" {
		t.Fatalf("expected identity report state for unbound C, got %+v", repC)
	}
	stC := dirs.syncRun(true)
	if stC.State != "identity" {
		t.Fatalf("expected identity sync state for unbound C, got %+v", stC)
	}

	// Verify A and B's anchors and verified calls are both completely intact and uncontaminated.
	ab := dirs.loadAnchors()
	if _, ok := ab.Accounts[anchorBinding(acctA)].Proofs[digest("resp-desk-a-000001")]; !ok {
		t.Fatalf("account A desktop proof lost after A->B->C switching: %+v", ab.Accounts)
	}
	if _, ok := ab.Accounts[anchorBinding(acctB)].Proofs[digest("resp-desk-b-000001")]; !ok {
		t.Fatalf("account B desktop proof lost after A->B->C switching: %+v", ab.Accounts)
	}
	if _, leaked := ab.Accounts[anchorBinding(acctC)]; leaked {
		t.Fatalf("unbound account C should not have anchors written: %+v", ab.Accounts[anchorBinding(acctC)])
	}
	if _, contaminated := ab.Accounts[anchorBinding(acctA)].Proofs[digest("resp-desk-b-000001")]; contaminated {
		t.Fatalf("account B proof leaked into account A")
	}

	vc, loaded := dirs.loadVerifiedCalls()
	if !loaded {
		t.Fatal("expected verified-calls.json loadable")
	}
	if _, ok := vc.Accounts[verifiedCallsBinding(acctA)]["resp-vc-a-00000001"]; !ok {
		t.Fatalf("account A verified call lost: %+v", vc.Accounts)
	}
	if _, ok := vc.Accounts[verifiedCallsBinding(acctB)]["resp-vc-b-00000001"]; !ok {
		t.Fatalf("account B verified call lost: %+v", vc.Accounts)
	}
	if _, contaminated := vc.Accounts[verifiedCallsBinding(acctA)]["resp-vc-b-00000001"]; contaminated {
		t.Fatalf("account B verified call leaked into account A")
	}
}

func TestMultiAccountUnboundAccountSilentFailClosed(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctC = "unbound@example.invalid"

	var totalHits atomic.Int32
	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-silent")
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalHits.Add(1)
		famA.ServeHTTP(w, r)
	}))
	t.Cleanup(srvA.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	// Reset HTTP counter after join.
	totalHits.Store(0)

	// Snapshot A's membership.dat bytes before switching to C.
	beforeMember, err := os.ReadFile(filepath.Join(dirs.data, authorizationFile))
	if err != nil {
		t.Fatal(err)
	}

	// Switch to unbound C.
	currentLogin.Store(acctC)
	if dirs.due(now) {
		t.Fatal("expected due(now)=false for unbound account C")
	}
	if st := dirs.syncRun(true); st.State != "identity" {
		t.Fatalf("expected identity state for unbound C syncRun, got %+v", st)
	}
	if rep := dirs.readReport(true); rep.Report != nil || rep.ReportState != "identity" {
		t.Fatalf("expected identity reportState for unbound C readReport, got %+v", rep)
	}
	if hits := totalHits.Load(); hits != 0 {
		t.Fatalf("unbound account C sent %d HTTP requests (must be 0)", hits)
	}

	afterMember, err := os.ReadFile(filepath.Join(dirs.data, authorizationFile))
	if err != nil || string(afterMember) != string(beforeMember) {
		t.Fatalf("unbound account C modified membership.dat")
	}
}

func TestMultiAccountSingleSlotUnbindAndFinalCleanup(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"
	const acctC = "unbound@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-stop")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-stop")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), 0.55)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeCLILogFile(t, cliDir, "acp-server-20261218_090522-2001.log", acctA, "resp-stop-a-000001")
	writeStep(t, cliDir, "conv-stop-a", "resp-stop-a-000001", "gemini-4-carbon", now.Add(-15*time.Minute), tokens{Input: 100000, Output: 20000})
	writeCLILogFile(t, cliDir, "acp-server-20261218_090622-2002.log", acctB, "resp-stop-b-000001")
	writeStep(t, cliDir, "conv-stop-b", "resp-stop-b-000001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 20000})

	// Join and sync both A and B.
	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("sync A: %+v", st)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("sync B: %+v", st)
	}

	// Unbound account C calling stopWithConsent must NOT remove A or B.
	currentLogin.Store(acctC)
	if st := dirs.stopWithConsent(true); st.State != "identity" {
		t.Fatalf("expected identity when unbound C calls stop, got %+v", st)
	}
	if store, _, err := dirs.loadMemberships(); err != nil || len(store.Slots) != 2 {
		t.Fatalf("unbound stop altered slots: len=%d err=%v", len(store.Slots), err)
	}

	// Panel leave while logged in as B removes ONLY B.
	currentLogin.Store(acctB)
	leaveRes := dirs.panelAction(panelAction{Op: "leave", Consent: true})
	if leaveRes.Local.State != "off" {
		t.Fatalf("expected panel leave B to return off, got %+v", leaveRes.Local)
	}
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) != 1 {
		t.Fatalf("expected 1 slot remaining after leaving B, got len=%d err=%v", len(store.Slots), err)
	}
	if _, ok := store.Slots[loginSlotKey(acctB)]; ok {
		t.Fatal("account B slot still present after leave")
	}
	vc, ok := dirs.loadVerifiedCalls()
	if !ok || len(vc.Accounts[verifiedCallsBinding(acctB)]) != 0 || len(vc.Accounts[verifiedCallsBinding(acctA)]) != 1 {
		t.Fatalf("expected only A verified calls remaining, got ok=%v accounts=%+v", ok, vc.Accounts)
	}

	// Account A still syncs and reads report cleanly.
	currentLogin.Store(acctA)
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("account A sync failed after B left: %+v", st)
	}
	if rep := dirs.readReport(true); rep.Report == nil || rep.Local.Server != srvA.URL {
		t.Fatalf("account A readReport failed after B left: %+v", rep)
	}

	// Unbind last remaining slot A -> all 8 state files removed.
	if st := dirs.stopWithConsent(true); st.State != "off" {
		t.Fatalf("stop A failed: %+v", st)
	}
	for _, name := range []string{authorizationFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile} {
		if _, err := os.Stat(filepath.Join(dirs.data, name)); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after last slot unbound, got err=%v", name, err)
		}
	}

	// Also verify explicit --all clears multiple slots at once.
	currentLogin.Store(acctA)
	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	if st := dirs.stopAllWithConsent(true); st.State != "off" {
		t.Fatalf("stopAllWithConsent failed: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); !os.IsNotExist(err) {
		t.Fatalf("expected authorizationFile removed after stop --all, got err=%v", err)
	}
}

func TestMultiAccountSingleSlotExpiryAndDeniedIsolation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-exp")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-exp")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), 0.50)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeCLILogFile(t, cliDir, "acp-server-20261218_090522-3001.log", acctA, "resp-exp-a-000001")
	writeStep(t, cliDir, "conv-exp-a", "resp-exp-a-000001", "gemini-4-carbon", now.Add(-15*time.Minute), tokens{Input: 100000, Output: 20000})

	// Join A and B.
	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}

	// Expire B's permit in membership.dat directly.
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	slotB := store.Slots[loginSlotKey(acctB)]
	slotB.Member.Permit.Until = now.Add(-time.Minute).UnixMilli()
	store.Slots[loginSlotKey(acctB)] = slotB
	if err := dirs.saveMemberships(store); err != nil {
		t.Fatal(err)
	}

	// Sync B -> expired, removes ONLY B.
	if st := dirs.syncRun(true); st.State != "expired" {
		t.Fatalf("expected expired for B, got %+v", st)
	}
	currentLogin.Store(acctA)
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("expected A unaffected after B expired, got %+v", st)
	}

	// Re-join B, then make FamilyB deny B's check -> removes ONLY B.
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	famB.revoked = true
	if st := dirs.syncRun(true); st.State != "denied" {
		t.Fatalf("expected denied for B, got %+v", st)
	}
	currentLogin.Store(acctA)
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("expected A unaffected after B denied, got %+v", st)
	}
}

func TestLegacySingleSlotLosslessMigration(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-mig")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-mig")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), 0.65)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	// Construct legacy v1 single-slot persistence files for Account A.
	legacyMember := membership{
		Server: srvA.URL,
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: famA.permit,
			Upload: famA.upload,
		},
	}
	if err := dirs.save(authorizationFile, legacyMember); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(stateFile, stateData{
		Version:   version,
		Interval:  420,
		LastState: "sent",
		Sent:      now.Add(-10 * time.Minute).UnixMilli(),
		Next:      now.Add(-time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	priorReset := now.Add(-24 * time.Hour).Truncate(time.Second).UnixMilli()
	if err := dirs.save(historyFile, bookFile{
		Binding: digest(famA.upload),
		Pools: map[string][]bookWindow{
			"Gemini": {{Start: priorReset - week, End: priorReset, amount: amount{Input: 2.5, Output: 1.0}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(acctA),
		Calls: map[string]call{
			"resp-legacy-vc-0001": {
				ID:     "resp-legacy-vc-0001",
				Model:  "gemini-4-carbon",
				At:     now.Add(-20 * time.Minute),
				tokens: tokens{Input: 150000, Output: 40000},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(anchorFile, anchorBook{
		Login: anchorBinding(acctA),
		Proofs: map[string]desktopProof{
			digest("resp-legacy-anchor-1"): {
				Owner: digest(digest("resp-legacy-anchor-1") + acctA),
				From:  now.Add(-30 * time.Minute).UnixNano(),
				At:    now.Add(-29 * time.Minute).UnixNano(),
				Until: now.Add(-28 * time.Minute).UnixNano(),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(quotaCacheFile, quotaCache{
		At:      now.UnixMilli(),
		Raw:     string(quotaDocumentFor(now, acctA, 0.65)),
		Binding: legacyMember.localBinding(acctA),
	}); err != nil {
		t.Fatal(err)
	}

	// First status & sync should migrate seamlessly without re-joining and include legacy verified call!
	stBefore := dirs.currentStatus()
	if stBefore.Server != srvA.URL || stBefore.Interval != 420 {
		t.Fatalf("legacy status load failed: %+v", stBefore)
	}
	stSync := dirs.syncRun(true)
	if stSync.State != "sent" {
		t.Fatalf("legacy sync failed: %+v", stSync)
	}
	if len(famA.uploads) != 1 || len(famA.uploads[0].Windows) == 0 || famA.uploads[0].Windows[0].amount.total() <= 0 {
		t.Fatalf("expected migrated verified call to contribute to uploaded usage: %+v", famA.uploads)
	}

	// Verify membership.dat is now v2 keyed by sha256(lower(acctA)).
	store, migrated, err := dirs.loadMemberships()
	if err != nil || migrated {
		t.Fatalf("expected membership.dat already migrated to v2: migrated=%v err=%v", migrated, err)
	}
	if slot, ok := store.Slots[loginSlotKey(acctA)]; !ok || slot.Legacy {
		t.Fatalf("expected canonical non-legacy slot for A, got ok=%v slot=%+v", ok, slot)
	}

	// Now join Account B and ensure A's migrated history, anchors, and verified calls remain intact.
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctA)
	bookA := dirs.loadBookForSlot(legacyMember, loginSlotKey(acctA))
	if len(bookA.Pools["Gemini"]) < 2 {
		t.Fatalf("expected legacy history window + new window preserved for A, got %+v", bookA.Pools["Gemini"])
	}
	ab := dirs.loadAnchors()
	if _, ok := ab.Accounts[anchorBinding(acctA)].Proofs[digest("resp-legacy-anchor-1")]; !ok {
		t.Fatalf("expected legacy desktop anchor preserved for A, got %+v", ab.Accounts)
	}
}

func TestMultiAccountMidSyncAccountSwitchGuard(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	var switchOnce sync.Once
	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-race")
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/check" {
			// Simulate user switching account from A to B mid-sync.
			switchOnce.Do(func() {
				currentLogin.Store(acctB)
			})
		}
		famA.ServeHTTP(w, r)
	}))
	t.Cleanup(srvA.Close)

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}

	st := dirs.syncRun(true)
	if st.State != "identity" {
		t.Fatalf("expected guard to abort mid-sync account switch with identity, got %+v", st)
	}
	if len(famA.uploads) != 0 {
		t.Fatalf("expected 0 uploads after mid-sync account switch, got %d", len(famA.uploads))
	}
}

func TestMultiAccountFailClosedOnCorruptedStoreRead(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"
	slotA := loginSlotKey(acctA)
	slotB := loginSlotKey(acctB)

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-corrupt")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-corrupt")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, acctA, 0.75)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctA)

	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	memberA := store.Slots[slotA].Member
	memberB := store.Slots[slotB].Member

	// Pre-seed A and B slots in all 5 shared multi-slot files.
	if err := dirs.saveSlotState(slotA, stateData{LastState: "sent", Interval: 300}, false); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveSlotState(slotB, stateData{LastState: "sent", Interval: 600}, false); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveBookForSlot(slotA, &bookFile{Binding: digest(memberA.Upload), Pools: map[string][]bookWindow{}}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveBookForSlot(slotB, &bookFile{Binding: digest(memberB.Upload), Pools: map[string][]bookWindow{}}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalFile, slotA, personalCache{At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalFile, slotB, personalCache{At: now.UnixMilli(), Binding: memberB.localBinding(acctB)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalViewFile, slotA, personalCache{Schema: personalViewSchema, At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalViewFile, slotB, personalCache{Schema: personalViewSchema, At: now.UnixMilli(), Binding: memberB.localBinding(acctB)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveQuotaStore(quotaStore{
		Schema: multiSlotVersion,
		Slots: map[string]quotaCache{
			slotA: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctA, 0.80)), Binding: memberA.localBinding(acctA)},
			slotB: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.50)), Binding: memberB.localBinding(acctB)},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Inject non-os.ErrNotExist read errors (corrupted/unsealable bytes) into all 5 files.
	corrupted := []byte("CORRUPTED-UNSEALABLE-PAYLOAD-DO-NOT-OVERWRITE")
	for _, name := range []string{stateFile, historyFile, personalFile, personalViewFile, quotaCacheFile} {
		if err := os.WriteFile(filepath.Join(dirs.data, name), corrupted, 0600); err != nil {
			t.Fatal(err)
		}
	}

	assertUnchanged := func(name string) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(dirs.data, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(got, corrupted) {
			t.Fatalf("%s was overwritten on non-ErrNotExist read error", name)
		}
	}

	if err := dirs.saveSlotState(slotA, stateData{LastState: "sent", Interval: 120}, false); err == nil {
		t.Fatalf("expected saveSlotState to fail-closed on corrupted %s", stateFile)
	}
	assertUnchanged(stateFile)

	if err := dirs.saveBookForSlot(slotA, &bookFile{Binding: digest(memberA.Upload), Pools: map[string][]bookWindow{}}); err == nil {
		t.Fatalf("expected saveBookForSlot to fail-closed on corrupted %s", historyFile)
	}
	assertUnchanged(historyFile)

	if err := dirs.savePersonalSlot(personalFile, slotA, personalCache{At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err == nil {
		t.Fatalf("expected savePersonalSlot(%s) to fail-closed on corrupted file", personalFile)
	}
	assertUnchanged(personalFile)

	if err := dirs.savePersonalSlot(personalViewFile, slotA, personalCache{Schema: personalViewSchema, At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err == nil {
		t.Fatalf("expected savePersonalSlot(%s) to fail-closed on corrupted file", personalViewFile)
	}
	assertUnchanged(personalViewFile)

	gotQuota, err := dirs.quotaWithTimeoutErr(context.Background(), memberA, acctA, 2*time.Second)
	if err != nil || gotQuota.Raw == "" {
		t.Fatalf("expected quotaWithTimeoutErr to return fresh quota while skipping write, got err=%v quota=%+v", err, gotQuota)
	}
	assertUnchanged(quotaCacheFile)
}

func TestMultiAccountLegacyV1FilesNotDeletedByForeignJoinOrStopSlot(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-v1guard")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-v1guard")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	memberA := store.Slots[loginSlotKey(acctA)].Member
	bindingA := memberA.localBinding(acctA)

	// Seed legacy v1 quota.json, personal.dat, and personal-view.dat belonging to Account A.
	legacyQuota := quotaCache{At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctA, 0.65)), Binding: bindingA}
	if err := dirs.save(quotaCacheFile, legacyQuota); err != nil {
		t.Fatal(err)
	}
	legacyPersonal := personalCache{At: now.UnixMilli(), Binding: bindingA}
	if err := dirs.save(personalFile, legacyPersonal); err != nil {
		t.Fatal(err)
	}
	legacyView := personalCache{Schema: personalViewSchema, At: now.UnixMilli(), Binding: bindingA}
	if err := dirs.save(personalViewFile, legacyView); err != nil {
		t.Fatal(err)
	}

	assertLegacyAIntact := func(step string) {
		t.Helper()
		_, lq, _, err := dirs.loadQuotaStore()
		if err != nil || lq == nil || lq.Binding != bindingA {
			t.Fatalf("%s: expected A's legacy v1 quota.json intact, got lq=%+v err=%v", step, lq, err)
		}
		_, lp, err := dirs.loadPersonalStore(personalFile)
		if err != nil || lp == nil || lp.Binding != bindingA {
			t.Fatalf("%s: expected A's legacy v1 personal.dat intact, got lp=%+v err=%v", step, lp, err)
		}
		_, lv, err := dirs.loadPersonalStore(personalViewFile)
		if err != nil || lv == nil || lv.Binding != bindingA {
			t.Fatalf("%s: expected A's legacy v1 personal-view.dat intact, got lv=%+v err=%v", step, lv, err)
		}
	}

	// (a) New account B joins: A's legacy v1 files must NOT be wildcard-deleted.
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	assertLegacyAIntact("after foreign account B join")

	// (b) While logged in as A (so stopSlot for B has localBinding == ""), stop B by slot hash.
	currentLogin.Store(acctA)
	st := dirs.stopTargetWithConsent(true, loginSlotKey(acctB), false)
	if st.State != "off" {
		t.Fatalf("expected stopTargetWithConsent for B to succeed, got %+v", st)
	}
	assertLegacyAIntact("after stopping slot B while logged in as A")

	// Also verify stopping B while logged out (login == "") leaves A's legacy v1 files intact.
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store("")
	st = dirs.stopTargetWithConsent(true, loginSlotKey(acctB), false)
	if st.State != "off" {
		t.Fatalf("expected stopTargetWithConsent for B while logged out to succeed, got %+v", st)
	}
	assertLegacyAIntact("after stopping slot B while logged out")
}

func TestMultiAccountPersistSessionSaltConcurrentWithJoinAndStop(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-salt-race")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-salt-race")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevLayout := sessionSaltLayout
	sessionSaltLayout = func() (paths, error) { return dirs, nil }
	t.Cleanup(func() { sessionSaltLayout = prevLayout })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	memberA := store.Slots[loginSlotKey(acctA)].Member

	// Part 1: persistSessionSalt(A) concurrent with joinHistory(B) must never drop slot B.
	for iter := 0; iter < 5; iter++ {
		currentLogin.Store(acctB)
		var wg sync.WaitGroup
		stopSalt := make(chan struct{})
		wg.Add(1)
		go func(round int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stopSalt:
					return
				default:
					memberA.persistSessionSalt(fmt.Sprintf("salt-join-%d-%d", round, i))
				}
			}
		}(iter)

		if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
			close(stopSalt)
			wg.Wait()
			t.Fatalf("iter %d: join B failed: %v", iter, err)
		}
		close(stopSalt)
		wg.Wait()

		gotStore, _, err := dirs.loadMemberships()
		if err != nil {
			t.Fatalf("iter %d: loadMemberships failed: %v", iter, err)
		}
		if _, ok := gotStore.Slots[loginSlotKey(acctA)]; !ok {
			t.Fatalf("iter %d: slot A missing after concurrent persistSessionSalt + join B", iter)
		}
		if _, ok := gotStore.Slots[loginSlotKey(acctB)]; !ok {
			t.Fatalf("iter %d: slot B lost after concurrent persistSessionSalt + join B", iter)
		}

		// Part 2: persistSessionSalt(A) concurrent with stopSlot(A) must never resurrect slot A.
		var wgStop sync.WaitGroup
		stopSalt2 := make(chan struct{})
		wgStop.Add(1)
		go func(round int) {
			defer wgStop.Done()
			for i := 0; ; i++ {
				select {
				case <-stopSalt2:
					return
				default:
					memberA.persistSessionSalt(fmt.Sprintf("salt-stop-%d-%d", round, i))
				}
			}
		}(iter)

		st := dirs.stopTargetWithConsent(true, loginSlotKey(acctA), false)
		close(stopSalt2)
		wgStop.Wait()
		if st.State != "off" {
			t.Fatalf("iter %d: stopSlot A failed: %+v", iter, st)
		}

		afterStop, _, err := dirs.loadMemberships()
		if err != nil {
			t.Fatalf("iter %d: loadMemberships after stop A failed: %v", iter, err)
		}
		if _, ok := afterStop.Slots[loginSlotKey(acctA)]; ok {
			t.Fatalf("iter %d: deleted slot A was resurrected by concurrent persistSessionSalt", iter)
		}
		if _, ok := afterStop.Slots[loginSlotKey(acctB)]; !ok {
			t.Fatalf("iter %d: slot B missing after stop A", iter)
		}

		// Re-join A for the next iteration.
		currentLogin.Store(acctA)
		if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
			t.Fatalf("iter %d: re-join A failed: %v", iter, err)
		}
		reStore, _, err := dirs.loadMemberships()
		if err != nil {
			t.Fatal(err)
		}
		memberA = reStore.Slots[loginSlotKey(acctA)].Member
	}
}

func TestMultiAccountDecodeProtectedFailClosedOnMismatch(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-decode")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveSlotState(loginSlotKey(acctA), stateData{LastState: "sent", Interval: 300}, false); err != nil {
		t.Fatal(err)
	}

	// Logged in as B: single-slot v2 files belonging to A must fail closed.
	currentLogin.Store(acctB)
	var m membership
	if err := dirs.load(authorizationFile, &m); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected membership decode mismatch to fail closed, got err=%v member=%+v", err, m)
	}
	var st stateData
	if err := dirs.load(stateFile, &st); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected state decode mismatch to fail closed, got err=%v state=%+v", err, st)
	}

	// Logged out (empty login): single-slot fallback still works for legacy/unit callers.
	currentLogin.Store("")
	if err := dirs.load(authorizationFile, &m); err != nil || m.Upload == "" {
		t.Fatalf("expected empty-login single-slot fallback to succeed, got err=%v member=%+v", err, m)
	}
	if err := dirs.load(stateFile, &st); err != nil || st.LastState != "sent" {
		t.Fatalf("expected empty-login single-slot state fallback to succeed, got err=%v state=%+v", err, st)
	}
}

func TestMultiAccountStopSlotStorageErrorDoesNotWipeOtherAccounts(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-stop-guard")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-stop-guard")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}

	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	slotA := loginSlotKey(acctA)
	slotB := loginSlotKey(acctB)
	memberA := store.Slots[slotA].Member
	memberB := store.Slots[slotB].Member

	if err := dirs.saveSlotState(slotA, stateData{LastState: "sent", Interval: 300}, false); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveQuotaStore(quotaStore{
		Schema: multiSlotVersion,
		Slots: map[string]quotaCache{
			slotA: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctA, 0.80)), Binding: memberA.localBinding(acctA)},
			slotB: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.50)), Binding: memberB.localBinding(acctB)},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalFile, slotA, personalCache{At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.savePersonalSlot(personalViewFile, slotA, personalCache{Schema: personalViewSchema, At: now.UnixMilli(), Binding: memberA.localBinding(acctA)}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveBookForSlot(slotA, &bookFile{Binding: digest(memberA.Upload), Pools: map[string][]bookWindow{}}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctA)
	writeDesktopProfile(t, dirs, acctA)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-5*time.Minute), "resp-guard-a-000001"))
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatal(err)
	}
	dirs.mergeAndPersistVerifiedCalls(acctA, map[string]call{
		"resp-guard-vc-a-0001": {ID: "resp-guard-vc-a-0001", Model: "gemini-4-carbon", At: now.Add(-5 * time.Minute), tokens: tokens{Input: 10000, Output: 2000}},
	}, nil, now.Add(-time.Hour), now)

	// Corrupt membership.dat to simulate invalidStorage / locked keyring load failure.
	corrupted := []byte("corrupted-membership-ciphertext")
	if err := os.WriteFile(filepath.Join(dirs.data, authorizationFile), corrupted, 0600); err != nil {
		t.Fatal(err)
	}

	protectedFiles := []string{
		authorizationFile,
		stateFile,
		quotaCacheFile,
		personalFile,
		personalViewFile,
		historyFile,
		anchorFile,
		verifiedCallsFile,
	}
	assertFilesExist := func(step string) {
		t.Helper()
		for _, name := range protectedFiles {
			if _, err := os.Stat(filepath.Join(dirs.data, name)); err != nil {
				t.Fatalf("%s: expected %s to remain intact, got err=%v", step, name, err)
			}
		}
	}

	// Targeted stop by slot hash must fail closed with "storage" and never wipe other accounts.
	if st := dirs.stopTargetWithConsent(true, slotB, false); st.State != invalidStorage.Error() {
		t.Fatalf("expected stopTargetWithConsent(slotHash) to return %q, got %+v", invalidStorage.Error(), st)
	}
	assertFilesExist("after targeted stop by slot hash on storage error")

	// Targeted stop by email must also fail closed with "storage" and never wipe other accounts.
	if st := dirs.stopTargetWithConsent(true, acctB, false); st.State != invalidStorage.Error() {
		t.Fatalf("expected stopTargetWithConsent(email) to return %q, got %+v", invalidStorage.Error(), st)
	}
	assertFilesExist("after targeted stop by email on storage error")

	// Untargeted stop (empty target) preserves legacy stopAll compatibility on corrupt storage.
	if st := dirs.stopTargetWithConsent(true, "", false); st.State != "off" {
		t.Fatalf("expected untargeted stopTargetWithConsent to fall back to stopAll, got %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected untargeted stopAll to remove %s, got err=%v", authorizationFile, err)
	}
}

func TestMultiAccountStopSlotDeletesLegacyQuotaKey(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-legacy-quota")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-legacy-quota")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}

	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	slotA := loginSlotKey(acctA)
	slotB := loginSlotKey(acctB)
	bindingA := store.Slots[slotA].Member.localBinding(acctA)
	bindingB := store.Slots[slotB].Member.localBinding(acctB)
	legacyKeyB := digest("legacy-quota\x00" + bindingB)

	if err := dirs.saveQuotaStore(quotaStore{
		Schema: multiSlotVersion,
		Slots: map[string]quotaCache{
			slotA:      {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctA, 0.80)), Binding: bindingA},
			slotB:      {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.50)), Binding: bindingB},
			legacyKeyB: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.45)), Binding: bindingB},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// While logged in as A, stop B by slot hash.
	currentLogin.Store(acctA)
	if st := dirs.stopTargetWithConsent(true, slotB, false); st.State != "off" {
		t.Fatalf("expected stopTargetWithConsent(slotB) to succeed, got %+v", st)
	}

	qs, legacy, _, err := dirs.loadQuotaStore()
	if err != nil || legacy != nil {
		t.Fatalf("expected v2 quota store after stopping B, got err=%v legacy=%+v", err, legacy)
	}
	if _, ok := qs.Slots[slotB]; ok {
		t.Fatalf("expected slotB quota entry deleted, still present: %+v", qs.Slots)
	}
	if _, ok := qs.Slots[legacyKeyB]; ok {
		t.Fatalf("expected legacy-quota key for B deleted, still present: %+v", qs.Slots)
	}
	gotA, ok := qs.Slots[slotA]
	if !ok || gotA.Binding != bindingA {
		t.Fatalf("expected slotA quota entry intact, got ok=%v entry=%+v", ok, gotA)
	}
	for k, entry := range qs.Slots {
		if strings.Contains(entry.Raw, acctB) {
			t.Fatalf("found residual plaintext email for B in quota slot %s", k)
		}
	}
}

func TestMultiAccountStopSlotByHashUsesPersistedLocalBindingAndSurvivesSaltRotation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-local-binding")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)
	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-local-binding")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}

	slotA := loginSlotKey(acctA)
	slotB := loginSlotKey(acctB)

	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	bindingA := store.Slots[slotA].Member.localBinding(acctA)
	bindingB1 := store.Slots[slotB].Member.localBinding(acctB)
	if store.Slots[slotA].LocalBinding != bindingA || store.Slots[slotB].LocalBinding != bindingB1 {
		t.Fatalf("expected join to persist LocalBinding, got A=%q (want %q) B=%q (want %q)",
			store.Slots[slotA].LocalBinding, bindingA, store.Slots[slotB].LocalBinding, bindingB1)
	}

	// Simulate pre-upgrade v2 slot missing LocalBinding and verify syncRun backfills it.
	slotBEntry := store.Slots[slotB]
	slotBEntry.LocalBinding = ""
	store.Slots[slotB] = slotBEntry
	if err := dirs.saveMemberships(store); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	dirs.syncRun(false)

	store, _, err = dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	if store.Slots[slotB].LocalBinding != bindingB1 {
		t.Fatalf("expected syncRun to backfill LocalBinding=%q, got %q", bindingB1, store.Slots[slotB].LocalBinding)
	}

	// Simulate SessionSalt rotation followed by syncRun: LocalBinding updates to B2 and B1 is retained in LegacyLocalBindings.
	slotBEntry = store.Slots[slotB]
	slotBEntry.Member.SessionSalt = "rotated-session-salt-v2"
	store.Slots[slotB] = slotBEntry
	if err := dirs.saveMemberships(store); err != nil {
		t.Fatal(err)
	}
	bindingB2 := slotBEntry.Member.localBinding(acctB)
	if bindingB2 == bindingB1 {
		t.Fatal("expected SessionSalt rotation to change localBinding")
	}
	dirs.syncRun(false)

	store, _, err = dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	if store.Slots[slotB].LocalBinding != bindingB2 {
		t.Fatalf("expected syncRun to refresh LocalBinding to %q, got %q", bindingB2, store.Slots[slotB].LocalBinding)
	}
	if !slices.Contains(store.Slots[slotB].LegacyLocalBindings, bindingB1) {
		t.Fatalf("expected syncRun to retain pre-rotation binding %q in LegacyLocalBindings, got %v", bindingB1, store.Slots[slotB].LegacyLocalBindings)
	}

	// Verify privacy invariant: no raw email addresses in membership.dat.
	rawMembership, err := os.ReadFile(filepath.Join(dirs.data, authorizationFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawMembership), acctA) || strings.Contains(string(rawMembership), acctB) {
		t.Fatal("raw email address leaked into membership.dat")
	}

	// Seed A and B quota (including both pre- and post-rotation legacy-quota keys for B),
	// personal/personal-view (including legacy-personal keys for B), anchors, and verified calls.
	legacyQuotaB1 := digest("legacy-quota\x00" + bindingB1)
	legacyQuotaB2 := digest("legacy-quota\x00" + bindingB2)
	if err := dirs.saveQuotaStore(quotaStore{
		Schema: multiSlotVersion,
		Slots: map[string]quotaCache{
			slotA:         {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctA, 0.80)), Binding: bindingA},
			slotB:         {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.50)), Binding: bindingB2},
			legacyQuotaB1: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.45)), Binding: bindingB1},
			legacyQuotaB2: {At: now.UnixMilli(), Raw: string(quotaDocumentFor(now, acctB, 0.40)), Binding: bindingB2},
		},
	}); err != nil {
		t.Fatal(err)
	}

	legacyPersonalB1 := digest("legacy-personal\x00" + bindingB1)
	legacyPersonalB2 := digest("legacy-personal\x00" + bindingB2)
	for _, pFile := range []string{personalFile, personalViewFile} {
		schema := 0
		if pFile == personalViewFile {
			schema = personalViewSchema
		}
		if err := dirs.save(pFile, personalStore{
			Schema: multiSlotVersion,
			Slots: map[string]personalCache{
				slotA:            {Schema: schema, At: now.UnixMilli(), Binding: bindingA},
				slotB:            {Schema: schema, At: now.UnixMilli(), Binding: bindingB2},
				legacyPersonalB1: {Schema: schema, At: now.UnixMilli(), Binding: bindingB1},
				legacyPersonalB2: {Schema: schema, At: now.UnixMilli(), Binding: bindingB2},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	currentLogin.Store(acctA)
	writeDesktopProfile(t, dirs, acctA)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-5*time.Minute), "resp-lb-a-000001"))
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatal(err)
	}
	dirs.mergeAndPersistVerifiedCalls(acctA, map[string]call{
		"resp-lb-vc-a-0001": {ID: "resp-lb-vc-a-0001", Model: "gemini-4-carbon", At: now.Add(-5 * time.Minute), tokens: tokens{Input: 10000, Output: 2000}},
	}, nil, now.Add(-time.Hour), now)

	currentLogin.Store(acctB)
	writeDesktopProfile(t, dirs, acctB)
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-4*time.Minute), "resp-lb-b-000001"))
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatal(err)
	}
	dirs.mergeAndPersistVerifiedCalls(acctB, map[string]call{
		"resp-lb-vc-b-0001": {ID: "resp-lb-vc-b-0001", Model: "gemini-4-neon-d", At: now.Add(-4 * time.Minute), tokens: tokens{Input: 15000, Output: 3000}},
	}, nil, now.Add(-time.Hour), now)

	// Logged out (login == ""), stop B by slot hash.
	currentLogin.Store("")
	if st := dirs.stopTargetWithConsent(true, slotB, false); st.State != "off" {
		t.Fatalf("expected stopTargetWithConsent(slotB) while logged out to succeed, got %+v", st)
	}

	// Verify all B entries (quota, legacy-quota B1 & B2, personal & personal-view B1 & B2, anchors, verified calls) are removed,
	// while all A entries remain intact.
	qs, _, _, err := dirs.loadQuotaStore()
	if err != nil {
		t.Fatalf("loadQuotaStore: %v", err)
	}
	for _, k := range []string{slotB, legacyQuotaB1, legacyQuotaB2} {
		if _, ok := qs.Slots[k]; ok {
			t.Fatalf("expected quota key %s removed after stopping B", k)
		}
	}
	if _, ok := qs.Slots[slotA]; !ok {
		t.Fatalf("expected quota slotA preserved, got %+v", qs.Slots)
	}

	for _, pFile := range []string{personalFile, personalViewFile} {
		ps, _, err := dirs.loadPersonalStore(pFile)
		if err != nil {
			t.Fatalf("loadPersonalStore(%s): %v", pFile, err)
		}
		for _, k := range []string{slotB, legacyPersonalB1, legacyPersonalB2} {
			if _, ok := ps.Slots[k]; ok {
				t.Fatalf("expected %s key %s removed after stopping B", pFile, k)
			}
		}
		if _, ok := ps.Slots[slotA]; !ok {
			t.Fatalf("expected %s slotA preserved, got %+v", pFile, ps.Slots)
		}
	}

	ab := dirs.loadAnchors()
	if _, exists := ab.Accounts[anchorBinding(acctB)]; exists {
		t.Fatalf("expected B anchors removed, still present: %+v", ab.Accounts)
	}
	if _, exists := ab.Accounts[anchorBinding(acctA)].Proofs[digest("resp-lb-a-000001")]; !exists {
		t.Fatalf("expected A anchors preserved, got %+v", ab.Accounts)
	}

	vc, ok := dirs.loadVerifiedCalls()
	if !ok {
		t.Fatal("expected verified calls preserved for A")
	}
	if _, exists := vc.Accounts[verifiedCallsBinding(acctB)]; exists {
		t.Fatalf("expected B verified calls removed, still present: %+v", vc.Accounts)
	}
	if _, exists := vc.Accounts[verifiedCallsBinding(acctA)]["resp-lb-vc-a-0001"]; !exists {
		t.Fatalf("expected A verified calls preserved, got %+v", vc.Accounts)
	}
}

func TestSingleSlotNonLegacyDoesNotInheritLegacyStateOrPending(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	const acctA = "solo-new@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-solo-nonlegacy")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	stubIdentity(t, acctA)
	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, acctA, 0.70)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	invite := srvA.URL + "#" + famA.secret + famA.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}

	// Plant a leftover legacy state.dat with a stale Pending snapshot while the
	// membership store has only 1 non-legacy slot.
	legacyPending := &snapshot{
		Basis: basis,
		At:    now.Add(-2 * time.Minute).UnixMilli(),
		Windows: []window{{
			Pool:   "gemini",
			Codes:  []string{famA.permit.Code},
			Read:   now.Add(-2 * time.Minute).UnixMilli(),
			Reset:  now.Add(3 * 24 * time.Hour).UnixMilli(),
			Used:   0.99,
			Last:   now.Add(-2 * time.Minute).UnixMilli(),
			amount: amount{Input: 99.0, Output: 1.0, InputTokens: 999999},
		}},
	}
	if err := dirs.saveStateStore(stateStore{
		Schema: multiSlotVersion,
		Slots:  map[string]stateData{},
		Legacy: &stateData{
			LastState: "offline",
			Interval:  300,
			Pending:   legacyPending,
		},
	}); err != nil {
		t.Fatalf("saveStateStore legacy: %v", err)
	}

	cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeCLILogFile(t, cliDir, "acp-server-20261218_090522-2001.log", acctA, "resp-solo-fresh-0001")
	writeStep(t, cliDir, "conv-solo", "resp-solo-fresh-0001", "gemini-4-carbon", now.Add(-5*time.Minute), tokens{Input: 100000, Output: 20000})

	st := dirs.syncRun(true)
	if st.State != "sent" || st.Pending {
		t.Fatalf("expected clean sync for single non-legacy slot, got %+v", st)
	}
	famA.mu.Lock()
	uploads := slices.Clone(famA.uploads)
	famA.mu.Unlock()
	if len(uploads) != 1 {
		t.Fatalf("expected exactly 1 upload (fresh collection), got %d", len(uploads))
	}
	if got := uploads[0].Windows[0].total(); got >= 50.0 {
		t.Fatalf("non-legacy single slot inherited and uploaded legacy Pending snapshot: usd=%.2f", got)
	}
}

func TestPendingSnapshotBindingValidationRejectsUnboundOrForeign(t *testing.T) {
	cases := []struct {
		name           string
		pendingBinding string
	}{
		{name: "missing_binding", pendingBinding: ""},
		{name: "foreign_binding", pendingBinding: digest("foreign-account-binding")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			const acctA = "bound-user@example.invalid"

			famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-bind-"+tc.name)
			srvA := httptest.NewServer(famA)
			t.Cleanup(srvA.Close)

			stubIdentity(t, acctA)
			prevUsage := usageSource
			usageSource = func(_ context.Context, _ paths) []byte {
				return quotaDocumentFor(now, acctA, 0.65)
			}
			t.Cleanup(func() { usageSource = prevUsage })

			invite := srvA.URL + "#" + famA.secret + famA.permit.Code
			if st, err := dirs.join(invite, scope{CLI: true}); err != nil || st.State != "waiting" {
				t.Fatalf("join failed: %v %+v", err, st)
			}

			slotKey := loginSlotKey(acctA)
			bogusPending := &snapshot{
				Basis: basis,
				At:    now.Add(-1 * time.Minute).UnixMilli(),
				Windows: []window{{
					Pool:   "gemini",
					Codes:  []string{famA.permit.Code},
					Read:   now.Add(-1 * time.Minute).UnixMilli(),
					Reset:  now.Add(3 * 24 * time.Hour).UnixMilli(),
					Used:   0.88,
					Last:   now.Add(-1 * time.Minute).UnixMilli(),
					amount: amount{Input: 88.0, Output: 2.0, InputTokens: 888888},
				}},
			}
			if err := dirs.saveSlotState(slotKey, stateData{
				LastState:      "offline",
				Interval:       300,
				Pending:        bogusPending,
				PendingBinding: tc.pendingBinding,
			}, false); err != nil {
				t.Fatalf("saveSlotState: %v", err)
			}

			cliDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
			writeCLILogFile(t, cliDir, "acp-server-20261218_090522-2002.log", acctA, "resp-bound-fresh-0001")
			writeStep(t, cliDir, "conv-bound", "resp-bound-fresh-0001", "gemini-4-carbon", now.Add(-5*time.Minute), tokens{Input: 100000, Output: 20000})

			st := dirs.syncRun(true)
			if st.State != "sent" || st.Pending {
				t.Fatalf("expected sync to discard invalid Pending and send fresh snapshot, got %+v", st)
			}
			famA.mu.Lock()
			uploads := slices.Clone(famA.uploads)
			famA.mu.Unlock()
			if len(uploads) != 1 {
				t.Fatalf("expected 1 upload (fresh only), got %d", len(uploads))
			}
			if got := uploads[0].Windows[0].total(); got >= 50.0 {
				t.Fatalf("invalid Pending (%s) was uploaded: usd=%.2f", tc.name, got)
			}
			saved, _, err := dirs.loadSlotState(slotKey, false)
			if err != nil || saved.Pending != nil || saved.PendingBinding != "" {
				t.Fatalf("expected Pending and PendingBinding cleared on disk, err=%v saved=%+v", err, saved)
			}
		})
	}
}

func TestMultiAccountCrossAccountFirstWriteLegacyCacheFallbackAndCleanup(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice-xwrite@example.invalid"
	const acctB = "bob-xwrite@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-xwrite")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-xwrite")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	var usageFrac atomic.Value
	usageFrac.Store(0.75)
	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), usageFrac.Load().(float64))
	}
	t.Cleanup(func() { usageSource = prevUsage })

	// Join both accounts so memberships exist for guard() checks.
	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}

	mStore, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	slotA := loginSlotKey(acctA)
	slotB := loginSlotKey(acctB)
	memberA := mStore.Slots[slotA].Member
	memberB := mStore.Slots[slotB].Member
	bindingA := memberA.localBinding(acctA)
	bindingB := memberB.localBinding(acctB)

	if legacyPersonalSlotKey("") != "" || legacyQuotaSlotKey("") != "" {
		t.Fatal("expected empty legacy synthetic keys for empty binding")
	}

	t.Run("personal.dat and personal-view.dat fallback read and write cleanup", func(t *testing.T) {
		legacyKeyA := legacyPersonalSlotKey(bindingA)
		for _, tc := range []struct {
			file   string
			schema int
		}{
			{file: personalFile, schema: 0},
			{file: personalViewFile, schema: personalViewSchema},
		} {
			// Seed v1 single-slot file owned by Account A.
			cacheA := personalCache{
				Schema:  tc.schema,
				At:      now.Add(-30 * time.Second).UnixMilli(),
				Binding: bindingA,
			}
			if err := dirs.save(tc.file, cacheA); err != nil {
				t.Fatalf("seed v1 %s: %v", tc.file, err)
			}

			// Account B writes first, upgrading the file to v2 and stashing A under legacyKeyA.
			cacheB := personalCache{
				Schema:  tc.schema,
				At:      now.Add(-15 * time.Second).UnixMilli(),
				Binding: bindingB,
			}
			if err := dirs.savePersonalSlotLocked(context.Background(), tc.file, slotB, cacheB); err != nil {
				t.Fatalf("savePersonalSlotLocked(%s, B): %v", tc.file, err)
			}

			ps, legacy, err := dirs.loadPersonalStore(tc.file)
			if err != nil || legacy != nil {
				t.Fatalf("expected v2 %s with nil legacy, got legacy=%v err=%v", tc.file, legacy, err)
			}
			if _, ok := ps.Slots[legacyKeyA]; !ok {
				t.Fatalf("expected %s to preserve A under legacy key %s, got %+v", tc.file, legacyKeyA, ps.Slots)
			}
			if _, ok := ps.Slots[slotA]; ok {
				t.Fatalf("expected %s slotA not yet populated before A writes", tc.file)
			}

			// Account A reads via both loadPersonalSlot and loadPersonalSlotSafe (read-only fallback).
			gotA, fromLegacy, err := dirs.loadPersonalSlot(tc.file, slotA, bindingA)
			if err != nil || !fromLegacy || gotA.At != cacheA.At || gotA.Binding != bindingA {
				t.Fatalf("loadPersonalSlot(%s, A) = (%+v, fromLegacy=%v, err=%v); want At=%d", tc.file, gotA, fromLegacy, err, cacheA.At)
			}
			gotSafeA, fromLegacySafe, err := dirs.loadPersonalSlotSafe(context.Background(), tc.file, slotA, bindingA)
			if err != nil || !fromLegacySafe || gotSafeA.At != cacheA.At || gotSafeA.Binding != bindingA {
				t.Fatalf("loadPersonalSlotSafe(%s, A) = (%+v, fromLegacy=%v, err=%v); want At=%d", tc.file, gotSafeA, fromLegacySafe, err, cacheA.At)
			}

			// Empty binding must not match legacy synthetic key.
			if _, _, err := dirs.loadPersonalSlot(tc.file, slotA, ""); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected ErrNotExist for empty binding on %s, got %v", tc.file, err)
			}

			// Tampered / mismatched binding stored under a synthetic key must be rejected.
			badBinding := digest("mismatched-personal-binding")
			badKey := legacyPersonalSlotKey(badBinding)
			ps.Slots[badKey] = personalCache{Schema: tc.schema, At: now.UnixMilli(), Binding: bindingB}
			if err := dirs.save(tc.file, ps); err != nil {
				t.Fatal(err)
			}
			if _, _, err := dirs.loadPersonalSlot(tc.file, digest("other-slot"), badBinding); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected ErrNotExist for binding mismatch under legacy key on %s, got %v", tc.file, err)
			}

			// Account A writes to its canonical slot; legacyKeyA must be cleaned up and slotB preserved.
			newCacheA := personalCache{
				Schema:  tc.schema,
				At:      now.UnixMilli(),
				Binding: bindingA,
			}
			if err := dirs.savePersonalSlotLocked(context.Background(), tc.file, slotA, newCacheA); err != nil {
				t.Fatalf("savePersonalSlotLocked(%s, A): %v", tc.file, err)
			}

			psAfter, legacyAfter, err := dirs.loadPersonalStore(tc.file)
			if err != nil || legacyAfter != nil {
				t.Fatalf("loadPersonalStore(%s) after A write: legacy=%v err=%v", tc.file, legacyAfter, err)
			}
			if _, ok := psAfter.Slots[legacyKeyA]; ok {
				t.Fatalf("expected %s legacyKeyA deleted after A write, still present: %+v", tc.file, psAfter.Slots)
			}
			if got := psAfter.Slots[slotA]; got.At != newCacheA.At || got.Binding != bindingA {
				t.Fatalf("expected %s slotA updated to %+v, got %+v", tc.file, newCacheA, got)
			}
			if got := psAfter.Slots[slotB]; got.At != cacheB.At || got.Binding != bindingB {
				t.Fatalf("expected %s slotB preserved as %+v, got %+v", tc.file, cacheB, got)
			}
		}
	})

	t.Run("quota.json read-time fallback migration and cleanup", func(t *testing.T) {
		legacyKeyA := legacyQuotaSlotKey(bindingA)
		rawA := string(quotaDocumentFor(now, acctA, 0.42))
		// Seed v1 single-slot quota.json owned by Account A.
		if err := dirs.save(quotaCacheFile, quotaCache{
			At:      now.Add(-20 * time.Second).UnixMilli(),
			Raw:     rawA,
			Binding: bindingA,
		}); err != nil {
			t.Fatalf("seed v1 quota.json: %v", err)
		}

		// Account B writes first via quotaWithTimeoutErr, upgrading quota.json to v2.
		currentLogin.Store(acctB)
		usageFrac.Store(0.88)
		if qcB, err := dirs.quotaWithTimeoutErr(context.Background(), memberB, acctB, 5*time.Second); err != nil || qcB.Binding != bindingB {
			t.Fatalf("quotaWithTimeoutErr(B) = (%+v, %v)", qcB, err)
		}

		qs, legacy, _, err := dirs.loadQuotaStore()
		if err != nil || legacy != nil {
			t.Fatalf("expected v2 quota.json with nil legacy, got legacy=%v err=%v", legacy, err)
		}
		if _, ok := qs.Slots[legacyKeyA]; !ok {
			t.Fatalf("expected legacyKeyA preserved in quota.json, got %+v", qs.Slots)
		}
		if _, ok := qs.Slots[slotA]; ok {
			t.Fatalf("expected slotA absent before A reads, got %+v", qs.Slots)
		}

		// Account A reads cached quota; should hit legacyKeyA, migrate to slotA, and delete legacyKeyA.
		currentLogin.Store(acctA)
		gotA, ok := dirs.readCachedQuota(memberA, acctA, quotaCacheTTL)
		if !ok || gotA.Raw != rawA || gotA.Binding != bindingA {
			t.Fatalf("readCachedQuota(A) = (%+v, ok=%v); want rawA", gotA, ok)
		}

		qsAfter, legacyAfter, _, err := dirs.loadQuotaStore()
		if err != nil || legacyAfter != nil {
			t.Fatalf("loadQuotaStore after A read: legacy=%v err=%v", legacyAfter, err)
		}
		if _, ok := qsAfter.Slots[legacyKeyA]; ok {
			t.Fatalf("expected legacyKeyA removed after A read-time migration, still present: %+v", qsAfter.Slots)
		}
		if got := qsAfter.Slots[slotA]; got.Raw != rawA || got.Binding != bindingA {
			t.Fatalf("expected slotA migrated with rawA, got %+v", got)
		}
		if got, ok := qsAfter.Slots[slotB]; !ok || got.Binding != bindingB {
			t.Fatalf("expected slotB preserved, got %+v", qsAfter.Slots)
		}
	})

	t.Run("quota.json write-time cleanup when legacy entry is stale and binding mismatch rejection", func(t *testing.T) {
		legacyKeyA := legacyQuotaSlotKey(bindingA)
		staleRawA := string(quotaDocumentFor(now.Add(-10*time.Minute), acctA, 0.30))
		// Seed v1 single-slot quota.json owned by Account A with an expired timestamp (> quotaCacheTTL).
		if err := dirs.save(quotaCacheFile, quotaCache{
			At:      now.Add(-5 * time.Minute).UnixMilli(),
			Raw:     staleRawA,
			Binding: bindingA,
		}); err != nil {
			t.Fatalf("seed stale v1 quota.json: %v", err)
		}

		// Account B writes first, upgrading to v2 and preserving A under legacyKeyA.
		currentLogin.Store(acctB)
		usageFrac.Store(0.91)
		if _, err := dirs.quotaWithTimeoutErr(context.Background(), memberB, acctB, 5*time.Second); err != nil {
			t.Fatalf("quotaWithTimeoutErr(B): %v", err)
		}

		// Account A fetches fresh quota (stale entry misses TTL), writing slotA and deleting legacyKeyA.
		currentLogin.Store(acctA)
		usageFrac.Store(0.55)
		gotA, err := dirs.quotaWithTimeoutErr(context.Background(), memberA, acctA, 5*time.Second)
		if err != nil || gotA.Binding != bindingA || gotA.Raw == staleRawA {
			t.Fatalf("quotaWithTimeoutErr(A) = (%+v, %v); want fresh quota", gotA, err)
		}

		qsAfter, _, _, err := dirs.loadQuotaStore()
		if err != nil {
			t.Fatalf("loadQuotaStore: %v", err)
		}
		if _, ok := qsAfter.Slots[legacyKeyA]; ok {
			t.Fatalf("expected legacyKeyA cleaned up after A fresh write, still present: %+v", qsAfter.Slots)
		}
		if got := qsAfter.Slots[slotA]; got.Raw != gotA.Raw || got.Binding != bindingA {
			t.Fatalf("expected slotA written with fresh quota, got %+v", got)
		}
		if got, ok := qsAfter.Slots[slotB]; !ok || got.Binding != bindingB {
			t.Fatalf("expected slotB preserved, got %+v", qsAfter.Slots)
		}

		// Binding mismatch under legacyKeyA must be rejected by readCachedQuota.
		delete(qsAfter.Slots, slotA)
		qsAfter.Slots[legacyKeyA] = quotaCache{
			At:      now.UnixMilli(),
			Raw:     string(quotaDocumentFor(now, acctB, 0.25)),
			Binding: bindingB,
		}
		if err := dirs.saveQuotaStore(qsAfter); err != nil {
			t.Fatal(err)
		}
		if got, ok := dirs.readCachedQuota(memberA, acctA, quotaCacheTTL); ok {
			t.Fatalf("expected binding mismatch under legacyKeyA to be rejected, got %+v", got)
		}
	})
}
