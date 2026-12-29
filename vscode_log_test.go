package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeVSCodeStateDB(t *testing.T, dirs paths, edition string, items map[string]string) string {
	t.Helper()
	dbPath := filepath.Join(dirs.roaming, edition, "User", "globalStorage", "state.vscdb")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	for k, v := range items {
		if _, err := db.Exec(`INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)`, k, v); err != nil {
			t.Fatal(err)
		}
	}
	return dbPath
}

func writeVSCodeAntigravityProfile(t *testing.T, dirs paths, edition, email string) string {
	t.Helper()
	payload := map[string]any{
		"antigravity-storage": map[string]any{
			"agy.onboarding.lastLoginUsername": email,
			"agy.onboarding.lastLoginIsGcpTos": "false",
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return writeVSCodeStateDB(t, dirs, edition, map[string]string{
		vscodeExtensionStateKey: string(raw),
	})
}

func writeVSCodeHubLog(t *testing.T, dirs paths, name, content string, modTime time.Time) string {
	t.Helper()
	logDir := filepath.Join(dirs.home, ".gemini", "antigravity", "log")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	fullPath := filepath.Join(logDir, name)
	if err := os.WriteFile(fullPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if !modTime.IsZero() {
		if err := os.Chtimes(fullPath, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}
	return fullPath
}

func vscodeHubResponseLine(at time.Time, responseID string) string {
	return fmt.Sprintf(
		"I%s     739 http_helpers.go:974] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x606fb333d6e3ebc3 ResponseID: %s\n",
		desktopStamp(at), responseID,
	)
}

func vscodeHubStartupLines(at time.Time, pid int) string {
	return strings.Join([]string{
		fmt.Sprintf("I%s      50 server.go:4855] Starting language server process with pid %d\n", desktopStamp(at), pid),
		fmt.Sprintf("I%s     111 auth_status_telemetry.go:60] [auth-status] rpc=has_auth_token has_token=true\n", desktopStamp(at.Add(time.Second))),
		fmt.Sprintf("I%s     111 server.go:8459] Auth succeeded, refreshing features and managers\n", desktopStamp(at.Add(time.Second))),
		fmt.Sprintf("I%s     264 auth_status_telemetry.go:83] [auth-status] rpc=get_auth_status valid=true\n", desktopStamp(at.Add(2*time.Second))),
	}, "")
}

func TestVSCodeHubEndToEndWithoutStandaloneAntigravity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	// No %APPDATA%/Antigravity/app_storage.json or language_server.log at all (reproduces wo's environment).
	writeVSCodeAntigravityProfile(t, dirs, "Code", account)

	callAt := now.Add(-5 * time.Minute)
	logContent := vscodeHubStartupLines(now.Add(-10*time.Minute), 12345) +
		vscodeHubResponseLine(callAt.Add(200*time.Millisecond), "resp-vscode-e2e-0001")
	logPath := writeVSCodeHubLog(t, dirs, "cli-20261229_123945.log", logContent, callAt.Add(time.Second))

	desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktopDir, "conv-vscode", "resp-vscode-e2e-0001", "gemini-4-carbon-d", callAt, tokens{Input: 100000, Output: 25000, Read: 500000})

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 1 || calls["resp-vscode-e2e-0001"].ID != "resp-vscode-e2e-0001" {
		t.Fatalf("expected 1 verified VS Code hub call, got calls=%+v skips=%v", calls, skips)
	}
	if !calls["resp-vscode-e2e-0001"].VSCodeHub {
		t.Fatalf("expected VSCodeHub provenance flag set on call: %+v", calls["resp-vscode-e2e-0001"])
	}

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("VS Code hub syncRun failed: %+v uploads=%d", st, len(family.uploads))
	}
	if got := family.uploads[0].Windows[0].total(); got <= 0 {
		t.Fatalf("expected positive uploaded VS Code spend, got %v", got)
	}

	// Verify proof was persisted to anchors.json despite missing standalone app_storage.json.
	anchors := dirs.loadAnchors()
	if _, ok := anchors.proofsFor(account)[digest("resp-vscode-e2e-0001")]; !ok {
		t.Fatalf("expected VS Code hub call proof persisted in anchors.json, got %+v", anchors.proofsFor(account))
	}

	// Simulate VS Code restart rotating logs (removing previous session log).
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	writeVSCodeHubLog(t, dirs, "cli-20261229_130000.log", vscodeHubStartupLines(now.Add(-time.Minute), 99999), now)

	callsAfterRotate, skipsAfterRotate := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, dirs.loadAnchors(), now.Add(-time.Hour), now)
	if len(callsAfterRotate) != 1 || callsAfterRotate["resp-vscode-e2e-0001"].ID != "resp-vscode-e2e-0001" {
		t.Fatalf("expected anchored VS Code call to survive log rotation, got calls=%+v skips=%v", callsAfterRotate, skipsAfterRotate)
	}
}

func TestVSCodeHubInsidersAndCoexistenceWithStandaloneDesktop(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	// Code exists WITHOUT the extension; Code - Insiders has the extension bound to account.
	writeVSCodeStateDB(t, dirs, "Code", map[string]string{"unrelated.key": `"hello"`})
	writeVSCodeAntigravityProfile(t, dirs, "Code - Insiders", account)

	// Standalone Antigravity Desktop is also present and bound to account.
	writeDesktopProfile(t, dirs, account)

	tDesktop := now.Add(-12 * time.Minute)
	tVSCode := now.Add(-6 * time.Minute)
	tConflict := now.Add(-4 * time.Minute)

	writeDesktopLog(t, dirs,
		desktopResponseLine(tDesktop.Add(100*time.Millisecond), "resp-desktop-only-01")+
			desktopResponseLine(tConflict.Add(100*time.Millisecond), "resp-conflict-both01"),
	)
	writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
		vscodeHubStartupLines(now.Add(-15*time.Minute), 22222)+
			vscodeHubResponseLine(tVSCode.Add(100*time.Millisecond), "resp-vscode-only-001")+
			vscodeHubResponseLine(tConflict.Add(10*time.Second), "resp-conflict-both01"),
		tVSCode.Add(time.Second),
	)

	desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktopDir, "conv-mix", "resp-desktop-only-01", "gemini-4-neon-d", tDesktop, tokens{Input: 20000, Output: 5000})
	writeStep(t, desktopDir, "conv-mix", "resp-vscode-only-001", "gemini-4-carbon-d", tVSCode, tokens{Input: 30000, Output: 8000})
	writeStep(t, desktopDir, "conv-mix", "resp-conflict-both01", "gemini-4-neon-d", tConflict, tokens{Input: 10000, Output: 2000})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 non-conflicting calls (desktop + vscode insiders), got calls=%+v skips=%v", calls, skips)
	}
	if _, ok := calls["resp-desktop-only-01"]; !ok {
		t.Fatalf("standalone desktop call missing: %+v", calls)
	}
	if _, ok := calls["resp-vscode-only-001"]; !ok {
		t.Fatalf("VS Code Insiders hub call missing: %+v", calls)
	}
	if _, leaked := calls["resp-conflict-both01"]; leaked {
		t.Fatalf("conflicting timestamp call across desktop and vscode must be rejected: %+v", calls)
	}
}

func TestVSCodeHubRotatedSessionLogsAndLiveMultiWindow(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeVSCodeAntigravityProfile(t, dirs, "Code", account)

	tOldUnconfirmed := now.Add(-30 * time.Minute)
	tOldConfirmed := now.Add(-25 * time.Minute)
	tOldLive := now.Add(-15 * time.Minute)
	tLatest := now.Add(-5 * time.Minute)

	// 1. Old closed session without applyAuthResult: MUST NOT be default-trusted (prevents out-of-band switch leak).
	writeVSCodeHubLog(t, dirs, "cli-20261229_120000.log",
		vscodeHubStartupLines(tOldUnconfirmed.Add(-time.Minute), 99999999)+
			vscodeHubResponseLine(tOldUnconfirmed.Add(100*time.Millisecond), "resp-old-unconfirmed1"),
		tOldUnconfirmed.Add(time.Second),
	)

	// 2. Old closed session WITH explicit applyAuthResult matching account: MUST be trusted.
	writeVSCodeHubLog(t, dirs, "cli-20261229_120500.log",
		fmt.Sprintf("I%s       1 server_oauth.go:390] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\n", desktopStamp(tOldConfirmed.Add(-time.Minute)), account)+
			vscodeHubResponseLine(tOldConfirmed.Add(100*time.Millisecond), "resp-old-confirmed001"),
		tOldConfirmed.Add(time.Second),
	)

	// 3. Earlier multi-window session whose PID matches a live daemon/hub_*.json entry (use os.Getpid()).
	daemonDir := filepath.Join(dirs.home, ".gemini", "antigravity", "daemon")
	if err := os.MkdirAll(daemonDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "hub_49917.json"), []byte(fmt.Sprintf(`{"pid":%d}`, os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	writeVSCodeHubLog(t, dirs, "cli-20261229_121500.log",
		vscodeHubStartupLines(tOldLive.Add(-time.Minute), os.Getpid())+
			vscodeHubResponseLine(tOldLive.Add(100*time.Millisecond), "resp-live-window-0001"),
		tOldLive.Add(time.Second),
	)

	// 4. Newest session log (default-trusted).
	writeVSCodeHubLog(t, dirs, "cli-20261229_122500.log",
		vscodeHubStartupLines(tLatest.Add(-time.Minute), 77777)+
			vscodeHubResponseLine(tLatest.Add(100*time.Millisecond), "resp-latest-window001"),
		tLatest.Add(time.Second),
	)

	desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktopDir, "conv-sessions", "resp-old-unconfirmed1", "gemini-4-neon-d", tOldUnconfirmed, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktopDir, "conv-sessions", "resp-old-confirmed001", "gemini-4-neon-d", tOldConfirmed, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktopDir, "conv-sessions", "resp-live-window-0001", "gemini-4-neon-d", tOldLive, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktopDir, "conv-sessions", "resp-latest-window001", "gemini-4-neon-d", tLatest, tokens{Input: 10000, Output: 1000})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if _, leaked := calls["resp-old-unconfirmed1"]; leaked {
		t.Fatalf("old unconfirmed session call must not be default-trusted: %+v", calls)
	}
	for _, want := range []string{"resp-old-confirmed001", "resp-live-window-0001", "resp-latest-window001"} {
		if _, ok := calls[want]; !ok {
			t.Fatalf("expected call %s to be verified, got calls=%+v skips=%v", want, calls, skips)
		}
	}
	if !calls["resp-old-confirmed001"].ConfirmedSelf {
		t.Fatalf("expected ConfirmedSelf=true on explicitly applyAuthResult-verified call")
	}

	// Now add an even newer log containing an [auth-login] boundary: earlier default-trusted live window
	// must be cleared, while explicit applyAuthResult-confirmed older session stays valid.
	tBoundary := now.Add(-2 * time.Minute)
	writeVSCodeHubLog(t, dirs, "cli-20261229_122800.log",
		fmt.Sprintf("I%s  152716 login_telemetry.go:221] [auth-login] attempt=1 step=started\n", desktopStamp(tBoundary)),
		tBoundary.Add(time.Second),
	)
	callsAfterBoundary, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if _, leaked := callsAfterBoundary["resp-live-window-0001"]; leaked {
		t.Fatalf("boundary in newer hub log must invalidate earlier default-trusted calls: %+v", callsAfterBoundary)
	}
	if _, leaked := callsAfterBoundary["resp-latest-window001"]; leaked {
		t.Fatalf("boundary in newer hub log must invalidate earlier default-trusted calls: %+v", callsAfterBoundary)
	}
	if _, ok := callsAfterBoundary["resp-old-confirmed001"]; !ok {
		t.Fatalf("explicitly applyAuthResult-confirmed older log should remain verified: %+v", callsAfterBoundary)
	}
}

func TestVSCodeHubPersistDesktopLogProofsAndHooks(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeVSCodeAntigravityProfile(t, dirs, "Code", account)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}

	// 1. Watcher persistDesktopLogProofs anchors VS Code hub logs.
	tWatch := now.Add(-10 * time.Second)
	logPath := writeVSCodeHubLog(t, dirs, "cli-20261229_124500.log",
		vscodeHubStartupLines(now.Add(-2*time.Minute), 44444)+
			vscodeHubResponseLine(tWatch, "resp-watch-anchor0001"),
		tWatch.Add(time.Second),
	)
	seen := map[string]desktopLogStamp{}
	if err := dirs.persistDesktopLogProofs(now, seen); err != nil {
		t.Fatalf("persistDesktopLogProofs failed: %v", err)
	}
	if _, ok := dirs.loadAnchors().proofsFor(account)[digest("resp-watch-anchor0001")]; !ok {
		t.Fatalf("expected watch persistDesktopLogProofs to anchor VS Code hub ResponseID")
	}
	if _, ok := seen["vscode-hub:"+filepath.Join(dirs.home, ".gemini", "antigravity")]; !ok {
		t.Fatalf("expected seenLogs stamp recorded for VS Code hub dir: %+v", seen)
	}

	// 2. Hook PreInvocation + PostInvocation anchors new delta in VS Code hub log without standalone Desktop.
	preTime := now.Add(time.Second)
	transcript := filepath.Join(dirs.home, ".gemini", "antigravity", "brain", "conv-hook", ".system_generated", "logs", "transcript.jsonl")
	prePayload, _ := json.Marshal(map[string]any{
		"conversationId":  "conv-hook",
		"transcriptPath":  transcript,
		"hookEventName":   "PreInvocation",
		"invocationNum":   1,
		"initialNumSteps": 0,
	})
	dirs.handleHookPayload(prePayload, preTime)

	callAt := preTime.Add(500 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(vscodeHubResponseLine(callAt, "resp-hook-vscode-0001")); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	postPayload, _ := json.Marshal(map[string]any{
		"conversationId":  "conv-hook",
		"transcriptPath":  transcript,
		"hookEventName":   "PostInvocation",
		"invocationNum":   1,
		"initialNumSteps": 0,
	})
	dirs.handleHookPayload(postPayload, preTime.Add(2*time.Second))

	if _, ok := dirs.loadAnchors().proofsFor(account)[digest("resp-hook-vscode-0001")]; !ok {
		t.Fatalf("expected PreInvocation/PostInvocation hook to anchor VS Code hub ResponseID, got %+v", dirs.loadAnchors().proofsFor(account))
	}
}

func TestVSCodeHubFailClosedNegativeCases(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	t1 := now.Add(-10 * time.Minute)

	t.Run("mismatched state.vscdb email", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", "other@example.invalid")
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			vscodeHubStartupLines(t1.Add(-time.Minute), 11111)+
				vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-mismatch1"),
			t1.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-neg", "resp-vscode-mismatch1", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 || skips["unverified-conversation"] == 0 {
			t.Fatalf("mismatched state.vscdb must reject calls, got calls=%+v skips=%v", calls, skips)
		}
	})

	t.Run("missing state.vscdb without applyAuthResult", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			vscodeHubStartupLines(t1.Add(-time.Minute), 11111)+
				vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-missing01"),
			t1.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-neg", "resp-vscode-missing01", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("missing state.vscdb without applyAuthResult must reject calls, got %+v", calls)
		}
	})

	t.Run("disagreement between Code and Code - Insiders fails closed", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", account)
		writeVSCodeAntigravityProfile(t, dirs, "Code - Insiders", "other@example.invalid")
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			vscodeHubStartupLines(t1.Add(-time.Minute), 11111)+
				vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-disagree1"),
			t1.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-neg", "resp-vscode-disagree1", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("conflicting VS Code editions must fail closed, got %+v", calls)
		}
	})

	t.Run("corrupt state.vscdb fails closed", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		dbPath := filepath.Join(dirs.roaming, "Code", "User", "globalStorage", "state.vscdb")
		if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dbPath, []byte("not a valid sqlite database"), 0600); err != nil {
			t.Fatal(err)
		}
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			vscodeHubStartupLines(t1.Add(-time.Minute), 11111)+
				vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-corrupt01"),
			t1.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-neg", "resp-vscode-corrupt01", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("corrupt state.vscdb must fail closed, got %+v", calls)
		}
	})

	t.Run("foreign applyAuthResult and non-consumer quotaProject reject even anchored calls", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", account)
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			fmt.Sprintf("I%s       1 server_oauth.go:390] applyAuthResult: email=%s, authMethod=consumer, quotaProject=my-gcp-proj\n", desktopStamp(t1.Add(-2*time.Minute)), account)+
				vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-quotaproj"),
			t1.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-neg", "resp-vscode-quotaproj", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		// Even if an anchor existed for this ID, explicit foreign auth conflict must reject it.
		idHash := digest("resp-vscode-quotaproj")
		staleAnchors := anchorBook{
			Accounts: map[string]anchorAccount{
				anchorBinding(account): {
					Proofs: map[string]desktopProof{
						idHash: {
							Owner:    digest(idHash + account),
							From:     t1.Add(-time.Minute).UnixNano(),
							At:       t1.UnixNano(),
							Until:    t1.Add(time.Minute).UnixNano(),
							LogEvent: true,
						},
					},
				},
			},
		}
		calls, skips, rejected := dirs.evidenceWithConflicts(t.Context(), scope{Desktop: true}, account, staleAnchors, now.Add(-time.Hour), now)
		if len(calls) != 0 || !rejected["resp-vscode-quotaproj"] || skips["foreign-owner"] == 0 {
			t.Fatalf("foreign/quotaProject applyAuthResult must reject call, got calls=%+v skips=%v rejected=%v", calls, skips, rejected)
		}
	})

	t.Run("logout and auth-login boundary clears pre-boundary calls", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", account)
		tBefore := now.Add(-20 * time.Minute)
		tSwitch := now.Add(-15 * time.Minute)
		tAfter := now.Add(-5 * time.Minute)
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log",
			vscodeHubResponseLine(tBefore.Add(100*time.Millisecond), "resp-vscode-before001")+
				fmt.Sprintf("I%s     432 auth.go:99] user initiated logout\n", desktopStamp(tSwitch))+
				vscodeHubResponseLine(tAfter.Add(100*time.Millisecond), "resp-vscode-after0001"),
			tAfter.Add(time.Second),
		)
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-sw", "resp-vscode-before001", "gemini-4-neon-d", tBefore, tokens{Input: 10000, Output: 1000})
		writeStep(t, desktopDir, "conv-sw", "resp-vscode-after0001", "gemini-4-neon-d", tAfter, tokens{Input: 10000, Output: 1000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if _, leaked := calls["resp-vscode-before001"]; leaked {
			t.Fatalf("pre-logout call must be rejected: %+v", calls)
		}
		if _, ok := calls["resp-vscode-after0001"]; !ok {
			t.Fatalf("post-logout call should be accepted: %+v", calls)
		}
	})

	t.Run("reverse proxy non-google URL rejected", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", account)
		fakeLine := fmt.Sprintf(
			"I%s     739 http_helpers.go:974] URL: https://proxy.attacker.invalid/v1internal:streamGenerateContent?alt=sse Trace: 0x1234 ResponseID: resp-vscode-proxy0001\n",
			desktopStamp(t1.Add(100*time.Millisecond)),
		)
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log", vscodeHubStartupLines(t1.Add(-time.Minute), 11111)+fakeLine, t1.Add(time.Second))
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-px", "resp-vscode-proxy0001", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 || skips["unverified-conversation"] == 0 {
			t.Fatalf("non-google URL must be rejected, got calls=%+v skips=%v", calls, skips)
		}
	})

	t.Run("oversized hub log fails closed", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeVSCodeAntigravityProfile(t, dirs, "Code", account)
		orig := maxDesktopLogBytes
		maxDesktopLogBytes = 256
		t.Cleanup(func() { maxDesktopLogBytes = orig })

		bigLog := strings.Repeat("x", 300) + "\n" + vscodeHubResponseLine(t1.Add(100*time.Millisecond), "resp-vscode-biglog001")
		writeVSCodeHubLog(t, dirs, "cli-20261229_124000.log", bigLog, t1.Add(time.Second))
		desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktopDir, "conv-big", "resp-vscode-biglog001", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("oversized hub log must fail closed, got %+v", calls)
		}
	})

	t.Run("non-regular state.vscdb and hub log fail closed", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		// Directory in place of state.vscdb must fail closed on all platforms (including unprivileged Windows).
		dirDB := filepath.Join(dirs.roaming, "Code", "User", "globalStorage", "state.vscdb")
		if err := os.MkdirAll(dirDB, 0700); err != nil {
			t.Fatal(err)
		}
		if got := dirs.vscodeProfileEmail(context.Background()); got != "" {
			t.Fatalf("directory state.vscdb must fail closed, got %q", got)
		}
		// Directory in place of hub log file must be ignored.
		badLog := filepath.Join(dirs.home, ".gemini", "antigravity", "log", "cli-20261229_124000.log")
		if err := os.MkdirAll(badLog, 0700); err != nil {
			t.Fatal(err)
		}
		if logs := listVSCodeHubLogs(filepath.Join(dirs.home, ".gemini", "antigravity"), now.Add(-time.Hour)); len(logs) != 0 {
			t.Fatalf("directory hub log must not be listed, got %+v", logs)
		}
	})

	t.Run("symlinked state.vscdb fails closed", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		realDB := filepath.Join(t.TempDir(), "real.vscdb")
		db, err := sql.Open("sqlite", realDB)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE ItemTable (key TEXT UNIQUE, value BLOB)`)
		raw, _ := json.Marshal(map[string]any{"antigravity-storage": map[string]any{"agy.onboarding.lastLoginUsername": account}})
		_, _ = db.Exec(`INSERT INTO ItemTable (key, value) VALUES (?, ?)`, vscodeExtensionStateKey, string(raw))
		db.Close()

		linkDB := filepath.Join(dirs.roaming, "Code", "User", "globalStorage", "state.vscdb")
		if err := os.MkdirAll(filepath.Dir(linkDB), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDB, linkDB); err != nil {
			t.Skipf("symlink creation unavailable on this host: %v", err)
		}
		if got := dirs.vscodeProfileEmail(context.Background()); got != "" {
			t.Fatalf("symlinked state.vscdb must fail closed, got %q", got)
		}
	})
}

func TestFindAgyExeIncludesGeminiBin(t *testing.T) {
	dirs := testPaths(t)
	t.Setenv("PATH", t.TempDir())
	name := "agy"
	if runtime.GOOS == "windows" {
		name = "agy.exe"
	}
	binPath := filepath.Join(dirs.home, ".gemini", "bin", name)
	if err := os.MkdirAll(filepath.Dir(binPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := dirs.findAgyExe(); !pathEqual(got, binPath) {
		t.Fatalf("findAgyExe() = %q, want %q", got, binPath)
	}
}

func TestProcessAliveCurrentAndInvalidPID(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Fatalf("expected processAlive(os.Getpid()) == true")
	}
	if processAlive(0) || processAlive(-1) {
		t.Fatalf("expected processAlive(0/-1) == false")
	}
}

func TestVSCodeHubLivePIDRetainedWhenNTFSModTimeLagsBehindSince(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-10 * time.Minute)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeVSCodeAntigravityProfile(t, dirs, "Code", account)

	// Simulate Windows NTFS hardlink metadata lag: the live hub process started
	// before `since` and its directory entry ModTime still reads 20m before `since`,
	// even though a new ResponseID was written after `since`.
	daemonDir := filepath.Join(dirs.home, ".gemini", "antigravity", "daemon")
	if err := os.MkdirAll(daemonDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "hub_49917.json"), []byte(fmt.Sprintf(`{"pid":%d}`, os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}

	callAt := now.Add(-2 * time.Minute)
	staleMod := since.Add(-20 * time.Minute)
	writeVSCodeHubLog(t, dirs, "cli-20261229_123945.log",
		vscodeHubStartupLines(staleMod, os.Getpid())+
			vscodeHubResponseLine(callAt.Add(100*time.Millisecond), "resp-ntfs-lag-live01"),
		staleMod,
	)

	desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktopDir, "conv-lag", "resp-ntfs-lag-live01", "gemini-4-hydrogen-d", callAt, tokens{Input: 31744, Output: 78})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, since, now)
	if len(calls) != 1 || calls["resp-ntfs-lag-live01"].ID != "resp-ntfs-lag-live01" {
		t.Fatalf("live hub log with lagging NTFS ModTime must not be pruned, got calls=%+v skips=%v", calls, skips)
	}
}
