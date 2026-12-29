package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeDesktopProfile(t *testing.T, dirs paths, email string) {
	t.Helper()
	root := filepath.Join(dirs.roaming, "Antigravity")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{}
	if email != "" {
		payload["agy.onboarding.lastLoginUsername"] = email
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app_storage.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func desktopStamp(at time.Time) string {
	return at.Format("0102 15:04:05.000000")
}

func desktopResponseLine(at time.Time, responseID string) string {
	return fmt.Sprintf(
		"ERROR: logging before google.Init: I%s    3139 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x606fb333d6e3ebc3 ResponseID: %s\r\n",
		desktopStamp(at), responseID,
	)
}

func writeDesktopLog(t *testing.T, dirs paths, content string) {
	t.Helper()
	folder := filepath.Join(dirs.roaming, "Antigravity", "logs")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "language_server.log"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopPreInstallHistoryAndEndToEndSync(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	beforeLogin := now.Add(-30 * time.Minute)
	loginAt := now.Add(-20 * time.Minute)
	afterLogin := now.Add(-10 * time.Minute)

	logText := strings.Join([]string{
		desktopResponseLine(beforeLogin.Add(200*time.Millisecond), "resp-before-login-0001"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s     363 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=false\r\n", desktopStamp(loginAt.Add(-5*time.Second))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=2 step=started\r\n", desktopStamp(loginAt)),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:434] [auth-login] attempt=2 done outcome=success\r\n", desktopStamp(loginAt.Add(3*time.Second))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152901 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true\r\n", desktopStamp(loginAt.Add(4*time.Second))),
		desktopResponseLine(afterLogin.Add(350*time.Millisecond), "resp-after-login-00001"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  512974 auth_status_telemetry.go:82] [auth-status] ms=2855 rpc=get_auth_status valid=true\r\n", desktopStamp(afterLogin.Add(time.Minute))),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-pre", "resp-before-login-0001", "gemini-4-neon-d", beforeLogin, tokens{Input: 200000, Output: 20000})
	writeStep(t, desktop, "conv-post", "resp-after-login-00001", "gemini-4-neon-d", afterLogin, tokens{Input: 100000, Output: 30000, Read: 1000000})

	// No anchors.json at all (pre-install / before IDE restart).
	calls, skips := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 1 {
		t.Fatalf("expected 1 post-login desktop call, got %d (%+v) skips=%v", len(calls), calls, skips)
	}
	if _, ok := calls["resp-after-login-00001"]; !ok {
		t.Fatalf("post-login desktop response missing: %+v", calls)
	}
	if _, ok := calls["resp-before-login-0001"]; ok {
		t.Fatal("pre-login desktop response leaked across [auth-login] boundary")
	}
	if skips["unverified-conversation"] == 0 {
		t.Fatalf("expected unverified-conversation skip for pre-login row, got %v", skips)
	}

	// End-to-end sync uploads cleanly without anchors.json.
	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("desktop pre-install sync failed: %+v uploads=%d", st, len(family.uploads))
	}
	if got := family.uploads[0].Windows[0].total(); got <= 0 {
		t.Fatalf("expected positive uploaded desktop spend, got %v", got)
	}
}

func TestDesktopLogBoundaryProtection(t *testing.T) {
	cases := []struct {
		name     string
		boundary string
	}{
		{
			name:     "auth-login",
			boundary: "ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=1 step=started\r\n",
		},
		{
			name:     "has_token=false",
			boundary: "ERROR: logging before google.Init: I%s     363 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=false\r\n",
		},
		{
			name:     "non-transient valid=false",
			boundary: "ERROR: logging before google.Init: I%s     432 auth_status_telemetry.go:82] [auth-status] rpc=get_auth_status valid=false\r\n",
		},
		{
			name:     "explicit logout",
			boundary: "ERROR: logging before google.Init: I%s     432 auth.go:99] user initiated logout\r\n",
		},
		{
			name:     "explicit signout",
			boundary: "ERROR: logging before google.Init: I%s     432 auth.go:99] session signout complete\r\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			writeDesktopProfile(t, dirs, account)

			t1 := now.Add(-20 * time.Minute)
			tBoundary := now.Add(-15 * time.Minute)
			t2 := now.Add(-10 * time.Minute)

			logText := desktopResponseLine(t1.Add(100*time.Millisecond), "resp-before-boundary1") +
				fmt.Sprintf(tc.boundary, desktopStamp(tBoundary)) +
				desktopResponseLine(t2.Add(100*time.Millisecond), "resp-after-boundary01")
			writeDesktopLog(t, dirs, logText)

			desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
			writeStep(t, desktop, "conv-b", "resp-before-boundary1", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})
			writeStep(t, desktop, "conv-b", "resp-after-boundary01", "gemini-4-neon-d", t2, tokens{Input: 10000, Output: 1000})

			calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if _, leaked := calls["resp-before-boundary1"]; leaked {
				t.Fatalf("boundary %s failed to reject earlier ResponseID", tc.name)
			}
			if _, ok := calls["resp-after-boundary01"]; !ok {
				t.Fatalf("boundary %s dropped post-boundary ResponseID: calls=%+v skips=%v", tc.name, calls, skips)
			}
			if skips["unverified-conversation"] == 0 {
				t.Fatalf("expected unverified-conversation skip for pre-boundary call, got %v", skips)
			}
		})
	}
}

func TestDesktopLogForeignApplyAuthResultBlocksUntilRelogin(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	t1 := now.Add(-25 * time.Minute)
	tForeign := now.Add(-20 * time.Minute)
	t2 := now.Add(-18 * time.Minute)
	tLogin := now.Add(-12 * time.Minute)
	t3 := now.Add(-8 * time.Minute)

	logText := strings.Join([]string{
		desktopResponseLine(t1.Add(100*time.Millisecond), "resp-before-foreign01"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(tForeign)),
		desktopResponseLine(t2.Add(100*time.Millisecond), "resp-during-foreign01"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=3 step=started\r\n", desktopStamp(tLogin)),
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tLogin.Add(2*time.Second)), account),
		desktopResponseLine(t3.Add(100*time.Millisecond), "resp-after-relogin001"),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-f", "resp-before-foreign01", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-f", "resp-during-foreign01", "gemini-4-neon-d", t2, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-f", "resp-after-relogin001", "gemini-4-neon-d", t3, tokens{Input: 10000, Output: 1000})

	calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 1 || calls["resp-after-relogin001"].ID != "resp-after-relogin001" {
		t.Fatalf("expected only post-relogin response, got %+v", calls)
	}
}

func TestDesktopLogMismatchedProfileAndIdentityRejectAll(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	t1 := now.Add(-10 * time.Minute)

	t.Run("mismatched app_storage email", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, "other@example.invalid")
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(200*time.Millisecond), "resp-mismatch-prof001"))
		desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktop, "conv-m", "resp-mismatch-prof001", "gemini-4-neon-d", t1, tokens{Input: 50000, Output: 5000})

		calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("mismatched app_storage.json must reject all desktop responses, got %+v", calls)
		}
		if skips["unverified-conversation"] == 0 {
			t.Fatalf("expected unverified-conversation skip, got %v", skips)
		}
	})

	t.Run("missing app_storage.json", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(200*time.Millisecond), "resp-missing-prof0001"))
		desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktop, "conv-m", "resp-missing-prof0001", "gemini-4-neon-d", t1, tokens{Input: 50000, Output: 5000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("missing app_storage.json must reject all desktop responses, got %+v", calls)
		}
	})

	t.Run("mismatched dirs.login()", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, "other@example.invalid")
		writeDesktopProfile(t, dirs, account)
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(200*time.Millisecond), "resp-mismatch-cred001"))
		desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktop, "conv-m", "resp-mismatch-cred001", "gemini-4-neon-d", t1, tokens{Input: 50000, Output: 5000})

		calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("mismatched dirs.login() must reject desktop log responses, got %+v", calls)
		}
	})
}

func TestDesktopLogRoutineAndTransientAuthStatusPreserveHistory(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	t1 := now.Add(-20 * time.Minute)
	t2 := now.Add(-15 * time.Minute)
	t3 := now.Add(-10 * time.Minute)

	// Single-account log with NO [auth-login], plus routine [auth-status] true heartbeats
	// and real-world transient network jitter lines from language_server.log.
	logText := strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true\r\n", desktopStamp(t1.Add(-time.Minute))),
		desktopResponseLine(t1.Add(250*time.Millisecond), "resp-single-acct-0001"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s     432 auth_status_telemetry.go:82] [auth-status] rpc=get_auth_status valid=true\r\n", desktopStamp(t1.Add(time.Minute))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  511882 auth_status_telemetry.go:82] [auth-status] ms=9517 net_error=timeout reason=transient rpc=get_auth_status valid=false\r\n", desktopStamp(t2.Add(-2*time.Minute))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  512148 auth_status_telemetry.go:82] [auth-status] ms=5190 reason=other rpc=get_auth_status valid=false\r\n", desktopStamp(t2.Add(-time.Minute))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  546098 auth_status_telemetry.go:82] [auth-status] ms=5468 net_error=other reason=transient rpc=get_auth_status valid=false\r\n", desktopStamp(t2.Add(-30*time.Second))),
		desktopResponseLine(t2.Add(300*time.Millisecond), "resp-single-acct-0002"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  512974 auth_status_telemetry.go:82] [auth-status] ms=2855 rpc=get_auth_status valid=true\r\n", desktopStamp(t3.Add(-time.Minute))),
		desktopResponseLine(t3.Add(400*time.Millisecond), "resp-single-acct-0003"),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-s", "resp-single-acct-0001", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-s", "resp-single-acct-0002", "gemini-4-neon-d", t2, tokens{Input: 20000, Output: 2000})
	writeStep(t, desktop, "conv-s", "resp-single-acct-0003", "gemini-4-neon-d", t3, tokens{Input: 30000, Output: 3000})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 3 {
		t.Fatalf("expected all 3 single-account desktop calls preserved across routine/transient auth-status, got %d (%+v) skips=%v", len(calls), calls, skips)
	}
}

func TestDesktopLogTimestampSanityAndDuplicateConflict(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	tGood := now.Add(-10 * time.Minute)
	tSkewed := now.Add(-12 * time.Minute)
	tDup := now.Add(-8 * time.Minute)

	logText := strings.Join([]string{
		desktopResponseLine(tGood.Add(500*time.Millisecond), "resp-good-time-000001"),
		// Logged 10 minutes earlier than DB step timestamp -> outside +/-2m sanity window.
		desktopResponseLine(tSkewed.Add(-10*time.Minute), "resp-skew-time-000001"),
		// Same ResponseID logged twice with conflicting timestamps -> poisoned/rejected.
		desktopResponseLine(tDup.Add(100*time.Millisecond), "resp-dup-conflict0001"),
		desktopResponseLine(tDup.Add(900*time.Millisecond), "resp-dup-conflict0001"),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-t", "resp-good-time-000001", "gemini-4-neon-d", tGood, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-t", "resp-skew-time-000001", "gemini-4-neon-d", tSkewed, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-t", "resp-dup-conflict0001", "gemini-4-neon-d", tDup, tokens{Input: 10000, Output: 1000})

	calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 1 || calls["resp-good-time-000001"].ID != "resp-good-time-000001" {
		t.Fatalf("expected only timestamp-consistent non-duplicate response, got %+v", calls)
	}
}

func TestAddDesktopRoutineAuthStatusDoesNotDropHookProof(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	from := now.Add(-5 * time.Second).UnixNano()
	until := now

	// Routine valid=true, has_token=true, and transient network error must NOT abort addDesktop.
	routineChunk := []byte(strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true\r\n", desktopStamp(now.Add(-4*time.Second))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s     432 auth_status_telemetry.go:82] [auth-status] rpc=get_auth_status valid=true\r\n", desktopStamp(now.Add(-3*time.Second))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  512148 auth_status_telemetry.go:82] [auth-status] ms=5190 reason=other rpc=get_auth_status valid=false\r\n", desktopStamp(now.Add(-2500*time.Millisecond))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  546098 auth_status_telemetry.go:82] [auth-status] ms=5468 net_error=other reason=transient rpc=get_auth_status valid=false\r\n", desktopStamp(now.Add(-2*time.Second))),
		desktopResponseLine(now.Add(-time.Second), "resp-hook-routine-001"),
	}, ""))

	book := anchorBook{Login: anchorBinding(account), Proofs: map[string]desktopProof{}}
	book.addDesktop(routineChunk, account, desktopAuthDefaultTrusted, from, until)
	key := digest("resp-hook-routine-001")
	proof, ok := book.Proofs[key]
	if !ok || proof.Owner != digest(key+account) {
		t.Fatalf("routine [auth-status] wrongly aborted addDesktop: proofs=%+v", book.Proofs)
	}

	// Foreign prior state MUST abort addDesktop even with a completely clean delta chunk.
	blockedBook := anchorBook{Login: anchorBinding(account), Proofs: map[string]desktopProof{}}
	blockedBook.addDesktop(routineChunk, account, desktopAuthForeignBlocked, from, until)
	if len(blockedBook.Proofs) != 0 {
		t.Fatalf("desktopAuthForeignBlocked prior state failed to abort addDesktop: %+v", blockedBook.Proofs)
	}

	// Real auth boundaries MUST still abort addDesktop.
	aborts := []struct {
		name string
		line string
	}{
		{"auth-login", fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=2 step=started\r\n", desktopStamp(now.Add(-3*time.Second)))},
		{"has_token=false", fmt.Sprintf("ERROR: logging before google.Init: I%s     363 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=false\r\n", desktopStamp(now.Add(-3*time.Second)))},
		{"non-transient valid=false", fmt.Sprintf("ERROR: logging before google.Init: I%s     432 auth_status_telemetry.go:82] [auth-status] rpc=get_auth_status valid=false\r\n", desktopStamp(now.Add(-3*time.Second)))},
		{"applyAuthResult", fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(now.Add(-3*time.Second)), account)},
		{"logout", fmt.Sprintf("ERROR: logging before google.Init: I%s       1 auth.go:99] logout requested\r\n", desktopStamp(now.Add(-3*time.Second)))},
	}
	for _, tc := range aborts {
		t.Run(tc.name, func(t *testing.T) {
			chunk := []byte(tc.line + desktopResponseLine(now.Add(-time.Second), "resp-hook-aborted-001"))
			b := anchorBook{Login: anchorBinding(account), Proofs: map[string]desktopProof{}}
			b.addDesktop(chunk, account, desktopAuthDefaultTrusted, from, until)
			if len(b.Proofs) != 0 {
				t.Fatalf("%s failed to abort addDesktop: %+v", tc.name, b.Proofs)
			}
		})
	}
}

func TestDesktopPreInstallScanPersonalReadOnly(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	at := now.Add(-15 * time.Minute)
	writeDesktopLog(t, dirs, desktopResponseLine(at.Add(250*time.Millisecond), "resp-personal-ro-0001"))

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-ro", "resp-personal-ro-0001", "gemini-4-neon-d", at, tokens{Input: 100000, Output: 20000, Read: 500000})

	grant := testPermit(now)
	member := membership{
		Server:     "https://example.invalid",
		Scope:      scope{},
		redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	used := 25.0
	report := &familyReport{
		Group:   "Group",
		Now:     now.UnixMilli(),
		Pools:   []memberPool{{Name: "Gemini", Start: reset - week, Reset: reset, Read: now.UnixMilli(), Used: &used}},
		Members: []memberRow{{Name: "Alice", You: true, ViewOnly: true}},
	}

	windows := dirs.scanPersonalReadOnly(t.Context(), member, account, report, nil, now.UnixMilli())
	if len(windows) != 1 || windows[0].Pool != "Gemini" || len(windows[0].Buckets) != 1 || windows[0].Buckets[0].Requests != 1 {
		t.Fatalf("expected personal read-only desktop breakdown, got %+v", windows)
	}
}

func writeDesktopProfileAt(t *testing.T, root, email string) {
	t.Helper()
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{}
	if email != "" {
		payload["agy.onboarding.lastLoginUsername"] = email
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app_storage.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeDesktopLogAt(t *testing.T, root, content string) {
	t.Helper()
	folder := filepath.Join(root, "logs")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "language_server.log"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopRestartTruncationDeniesUnverifiedPreLogCalls(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	preCall1 := now.Add(-25 * time.Minute)
	preCall2 := now.Add(-15 * time.Minute)
	restartAt := now.Add(-5 * time.Minute)

	// Fresh post-restart language_server.log: zero auth boundaries, zero foreign auth, 0 ResponseIDs.
	truncatedLog := strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server.go:3499] Starting language server process with pid 12345\r\n", desktopStamp(restartAt)),
		fmt.Sprintf("ERROR: logging before google.Init: W%s       1 defaults.go:715] failed to get cs path\r\n", desktopStamp(restartAt.Add(10*time.Millisecond))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true\r\n", desktopStamp(restartAt.Add(20*time.Millisecond))),
	}, "")
	writeDesktopLog(t, dirs, truncatedLog)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-pre-1", "resp-pre-restart-0001", "gemini-4-neon-d", preCall1, tokens{Input: 100000, Output: 25000, Read: 500000})
	writeStep(t, desktop, "conv-pre-2", "resp-pre-restart-0002", "gemini-4-carbon-d", preCall2, tokens{Input: 80000, Output: 15000})

	// desktopLogOwnership must return 0 verified entries.
	res := desktopLogOwnership(filepath.Join(dirs.roaming, "Antigravity"), account, now.Add(-time.Hour), now)
	if len(res.verified) != 0 {
		t.Fatalf("expected 0 verified desktop log entries, got %+v", res)
	}

	// Default-deny: evidence must reject all pre-log SQLite records and count unverified-conversation.
	calls, skips := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 0 {
		t.Fatalf("expected 0 calls for unverified pre-log records, got %+v", calls)
	}
	if skips["unverified-conversation"] != 2 {
		t.Fatalf("expected 2 unverified-conversation skips, got %v", skips)
	}

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	// Two consecutive syncs must NOT write unverified records to anchors.json or verified-calls.json,
	// and must never launder them into uploads.
	for attempt := 1; attempt <= 2; attempt++ {
		st := dirs.syncRun(true)
		if st.State == "sent" || len(family.uploads) != 0 {
			t.Fatalf("attempt %d laundered unverified pre-log records: state=%+v uploads=%d", attempt, st, len(family.uploads))
		}
		if st.Skipped["unverified-conversation"] < 2 {
			t.Fatalf("attempt %d expected unverified-conversation skips, got %v", attempt, st.Skipped)
		}
		if book := dirs.loadAnchors(); len(book.Proofs) != 0 {
			t.Fatalf("attempt %d wrote unverified proofs to anchors.json: %+v", attempt, book.Proofs)
		}
		if vbook, loaded := dirs.loadVerifiedCalls(); loaded && len(vbook.Calls) != 0 {
			t.Fatalf("attempt %d wrote unverified calls to verified-calls.json: %+v", attempt, vbook.Calls)
		}
	}
}

func TestDesktopPersistedProofsSurviveLogRotationAndRestarts(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	call1At := now.Add(-25 * time.Minute)
	call2At := now.Add(-15 * time.Minute)

	// Initial session has direct ResponseID lines in language_server.log.
	initialLog := strings.Join([]string{
		desktopResponseLine(call1At.Add(200*time.Millisecond), "resp-verified-pre-001"),
		desktopResponseLine(call2At.Add(200*time.Millisecond), "resp-verified-pre-002"),
	}, "")
	writeDesktopLog(t, dirs, initialLog)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-pre-1", "resp-verified-pre-001", "gemini-4-neon-d", call1At, tokens{Input: 100000, Output: 25000, Read: 500000})
	writeStep(t, desktop, "conv-pre-2", "resp-verified-pre-002", "gemini-4-carbon-d", call2At, tokens{Input: 80000, Output: 15000})

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	// First sync: offline upload must STILL persist verified desktop proofs to anchors.json!
	family.fail = true
	if st := dirs.syncRun(true); st.State != "offline" || !st.Pending {
		t.Fatalf("expected offline queued sync, got %+v", st)
	}
	book := dirs.loadAnchors()
	if book.Login != anchorBinding(account) || len(book.Proofs) != 2 {
		t.Fatalf("expected 2 persisted desktop proofs even when upload is offline, got login=%q proofs=%d", book.Login, len(book.Proofs))
	}

	// Flush pending snapshot once back online.
	family.fail = false
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("expected flushed sent state, got %+v uploads=%d", st, len(family.uploads))
	}
	firstTotal := family.uploads[0].Windows[0].total()
	if firstTotal <= 0 {
		t.Fatalf("expected positive uploaded spend, got %v", firstTotal)
	}

	// IDE restart with rotated log and [auth-login] boundary (0 ResponseIDs):
	// persisted anchors.json MUST keep both verified calls and stay "sent" with identical spend.
	secondLog := strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server.go:3499] Starting language server process with pid 67890\r\n", desktopStamp(now.Add(-time.Minute))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=1 step=started\r\n", desktopStamp(now.Add(-50*time.Second))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s  152901 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true\r\n", desktopStamp(now.Add(-45*time.Second))),
	}, "")
	writeDesktopLog(t, dirs, secondLog)

	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 2 {
		t.Fatalf("restart lost persisted desktop proofs (flipped away from sent): %+v uploads=%d", st, len(family.uploads))
	}
	if got := family.uploads[1].Windows[0].total(); got != firstTotal {
		t.Fatalf("spend drifted after restart: got %v, want %v", got, firstTotal)
	}

	// Even with a completely 0-byte truncated log (mid-restart), persisted proofs MUST keep state == "sent".
	writeDesktopLog(t, dirs, "")
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 3 {
		t.Fatalf("0-byte log lost persisted desktop proofs: %+v uploads=%d", st, len(family.uploads))
	}
	if got := family.uploads[2].Windows[0].total(); got != firstTotal {
		t.Fatalf("spend drifted after 0-byte log truncation: got %v, want %v", got, firstTotal)
	}
}

func TestDesktopPreLogFailClosedOnAccountSwitchAndPostStartAntiForgery(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	preAt := now.Add(-30 * time.Minute)
	logStart := now.Add(-10 * time.Minute)
	postUnloggedAt := now.Add(-4 * time.Minute)

	// 1. Clean restart without direct ResponseID proof rejects BOTH pre-logStart and post-logStart unlogged calls.
	t.Run("reject pre-logStart and post-logStart unlogged calls", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(logStart)))
		desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
		writeStep(t, desktop, "conv-pre", "resp-unlogged-pre-001", "gemini-4-neon-d", preAt, tokens{Input: 10000, Output: 1000})
		writeStep(t, desktop, "conv-post", "resp-forged-post-0001", "gemini-4-neon-d", postUnloggedAt, tokens{Input: 50000, Output: 5000})

		calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
		if len(calls) != 0 {
			t.Fatalf("expected 0 unlogged calls accepted, got %+v skips=%v", calls, skips)
		}
		if skips["unverified-conversation"] != 2 {
			t.Fatalf("expected 2 unverified-conversation skips, got %v", skips)
		}
	})

	// 2. Auth boundary / foreign auth / mismatched profile MUST also reject pre-log .db calls.
	badCases := []struct {
		name    string
		profile string
		logLine string
	}{
		{
			name:    "auth-login",
			profile: account,
			logLine: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 login_telemetry.go:221] [auth-login] attempt=1 step=started\r\n", desktopStamp(logStart)),
		},
		{
			name:    "has_token=false",
			profile: account,
			logLine: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=false\r\n", desktopStamp(logStart)),
		},
		{
			name:    "foreign applyAuthResult",
			profile: account,
			logLine: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(logStart)),
		},
		{
			name:    "mismatched app_storage",
			profile: "other@example.invalid",
			logLine: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(logStart)),
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			dirs := testPaths(t)
			stubIdentity(t, account)
			writeDesktopProfile(t, dirs, tc.profile)
			writeDesktopLog(t, dirs, tc.logLine)
			desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
			writeStep(t, desktop, "conv-pre", "resp-pre-blocked-0001", "gemini-4-neon-d", preAt, tokens{Input: 10000, Output: 1000})

			calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(calls) != 0 {
				t.Fatalf("case %s leaked pre-log .db call: %+v", tc.name, calls)
			}
		})
	}
}

func TestDesktopNonAuthLogoutTextDoesNotWipeSeen(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	preAt := now.Add(-30 * time.Minute)
	startAt := now.Add(-20 * time.Minute)
	t1 := now.Add(-15 * time.Minute)
	t2 := now.Add(-10 * time.Minute)

	logText := strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(startAt)),
		desktopResponseLine(t1.Add(200*time.Millisecond), "resp-before-text-0001"),
		fmt.Sprintf("ERROR: logging before google.Init: I%s 1 workspace.go:88] indexing C:\\repo\\src\\oauth\\logout.ts and signout.tsx\r\n", desktopStamp(t1.Add(time.Minute))),
		fmt.Sprintf("ERROR: logging before google.Init: I%s 1 chat.go:42] user asked how to implement sign_out button\r\n", desktopStamp(t1.Add(2*time.Minute))),
		desktopResponseLine(t2.Add(200*time.Millisecond), "resp-after-text-00002"),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-n", "resp-pre-clean-000001", "gemini-4-neon-d", preAt, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-n", "resp-before-text-0001", "gemini-4-neon-d", t1, tokens{Input: 10000, Output: 1000})
	writeStep(t, desktop, "conv-n", "resp-after-text-00002", "gemini-4-neon-d", t2, tokens{Input: 10000, Output: 1000})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 logged desktop calls preserved and 1 unlogged pre-start call rejected: got %d (%+v) skips=%v", len(calls), calls, skips)
	}
	if _, ok := calls["resp-before-text-0001"]; !ok {
		t.Fatalf("missing resp-before-text-0001: %+v", calls)
	}
	if _, ok := calls["resp-after-text-00002"]; !ok {
		t.Fatalf("missing resp-after-text-00002: %+v", calls)
	}
	if _, leaked := calls["resp-pre-clean-000001"]; leaked {
		t.Fatal("unlogged pre-start call was wrongly accepted")
	}
}

func TestDesktopPersistProofsExtensionEvictionAndAccountGuard(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	root := filepath.Join(dirs.roaming, "Antigravity")
	writeDesktopProfile(t, dirs, account)

	began := now.Add(-5 * time.Minute)
	step1At := began.Add(1 * time.Second)
	step1End := began.Add(2 * time.Second)
	row1 := call{
		ID:          "resp-multistep-000001",
		Model:       "gemini-4-neon-d",
		Began:       began,
		At:          step1At,
		End:         step1End,
		DesktopRoot: root,
		tokens:      tokens{Input: 1000, Output: 200},
	}
	if err := dirs.persistDesktopProofs(account, map[string]call{row1.ID: row1}, now); err != nil {
		t.Fatalf("persist step 1 failed: %v", err)
	}

	// Step 2 finishes later with larger End; proof must extend and accept row2.
	step2At := began.Add(10 * time.Second)
	step2End := began.Add(12 * time.Second)
	row2 := row1
	row2.At = step2At
	row2.End = step2End
	if err := dirs.persistDesktopProofs(account, map[string]call{row2.ID: row2}, now); err != nil {
		t.Fatalf("persist step 2 failed: %v", err)
	}
	book := dirs.loadAnchors()
	id := digest(row2.ID)
	proof, ok := book.Proofs[id]
	if !ok || !proof.accepts(id, account, row2) {
		t.Fatalf("extended proof does not accept row2: proof=%+v row2=%+v", proof, row2)
	}

	// Account changed concurrently -> fail closed, do not write new proof.
	writeDesktopProfile(t, dirs, "other@example.invalid")
	row3 := row1
	row3.ID = "resp-blocked-switch01"
	if err := dirs.persistDesktopProofs(account, map[string]call{row3.ID: row3}, now); err == nil {
		t.Fatal("expected persistDesktopProofs to fail closed when app_storage.json changed")
	}
	if _, leaked := dirs.loadAnchors().Proofs[digest(row3.ID)]; leaked {
		t.Fatal("proof written despite app_storage.json mismatch")
	}

	// Eviction helper drops oldest entries rather than fresh ones.
	proofs := map[string]desktopProof{
		"old-1": {Owner: "o", From: 1, At: 100, Until: 101},
		"old-2": {Owner: "o", From: 1, At: 200, Until: 201},
		"new-1": {Owner: "o", From: 1, At: 300, Until: 301},
		"new-2": {Owner: "o", From: 1, At: 400, Until: 401},
	}
	if !evictOldestProofs(proofs, 2) || len(proofs) != 2 {
		t.Fatalf("evictOldestProofs failed: %+v", proofs)
	}
	if _, ok := proofs["new-1"]; !ok {
		t.Fatalf("evicted fresh proof new-1: %+v", proofs)
	}
	if _, ok := proofs["new-2"]; !ok {
		t.Fatalf("evicted fresh proof new-2: %+v", proofs)
	}
}

func TestDesktopInsidersDiscoveryRejectsUnloggedPreStart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	insidersDir := filepath.Join(dirs.home, ".gemini", "antigravity-insiders")
	insidersRoot := filepath.Join(dirs.roaming, "Antigravity - Insiders")
	writeDesktopProfileAt(t, insidersRoot, account)

	preAt := now.Add(-20 * time.Minute)
	startAt := now.Add(-5 * time.Minute)
	postAt := now.Add(-2 * time.Minute)

	logText := strings.Join([]string{
		fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(startAt)),
		desktopResponseLine(postAt.Add(150*time.Millisecond), "resp-insiders-post-01"),
	}, "")
	writeDesktopLogAt(t, insidersRoot, logText)

	writeStep(t, insidersDir, "conv-ins", "resp-insiders-pre-001", "gemini-4-neon-d", preAt, tokens{Input: 30000, Output: 5000})
	writeStep(t, insidersDir, "conv-ins", "resp-insiders-post-01", "gemini-4-neon-d", postAt, tokens{Input: 40000, Output: 6000})

	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 1 || calls["resp-insiders-post-01"].ID != "resp-insiders-post-01" {
		t.Fatalf("expected only logged Insiders desktop call, got %d (%+v) skips=%v", len(calls), calls, skips)
	}
	if skips["unverified-conversation"] != 1 {
		t.Fatalf("expected 1 unverified-conversation skip for unlogged Insiders pre-start call, got %v", skips)
	}
	if err := dirs.persistDesktopProofs(account, calls, now); err != nil {
		t.Fatalf("persist Insiders proofs failed: %v", err)
	}
	book := dirs.loadAnchors()
	if len(book.Proofs) != 1 {
		t.Fatalf("expected 1 Insiders proof persisted, got %d", len(book.Proofs))
	}
}

func TestDesktopWatchPersistLogProofsSurvivesSuddenRestart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	callAt := now.Add(-2 * time.Minute)
	writeDesktopLog(t, dirs, desktopResponseLine(callAt.Add(250*time.Millisecond), "resp-watch-anchored-1"))
	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-w", "resp-watch-anchored-1", "gemini-4-neon-d", callAt, tokens{Input: 90000, Output: 18000})

	// Background watcher pre-persists direct-log proofs before any syncRun occurs.
	seen := map[string]desktopLogStamp{}
	if err := dirs.persistDesktopLogProofs(now, seen); err != nil {
		t.Fatalf("persistDesktopLogProofs failed: %v", err)
	}
	book := dirs.loadAnchors()
	if book.Login != anchorBinding(account) || len(book.Proofs) != 1 {
		t.Fatalf("expected 1 pre-persisted desktop log proof, got login=%q proofs=%d", book.Login, len(book.Proofs))
	}

	// Simulate sudden IDE restart truncating language_server.log before first syncRun.
	writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(now.Add(-10*time.Second))))

	// First syncRun must still accept the pre-persisted call and upload successfully.
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("expected pre-persisted call to survive sudden restart, got %+v uploads=%d", st, len(family.uploads))
	}
	if got := family.uploads[0].Windows[0].total(); got <= 0 {
		t.Fatalf("expected positive uploaded spend, got %v", got)
	}

	// Profile mismatch must fail closed and not persist new proofs.
	writeDesktopProfile(t, dirs, "other@example.invalid")
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-5*time.Second), "resp-watch-foreign-01"))
	_ = dirs.persistDesktopLogProofs(now, seen)
	if _, leaked := dirs.loadAnchors().Proofs[digest("resp-watch-foreign-01")]; leaked {
		t.Fatal("persistDesktopLogProofs wrote proof despite app_storage.json mismatch")
	}
}

func TestDesktopWatchPersistLogProofsSkewWindowSurvivesRestart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	// writeStep creates rows with Began=callAt, At=callAt+1s, End=callAt+1s.
	afterEndCallAt := now.Add(-6 * time.Minute)
	beforeBeganCallAt := now.Add(-5 * time.Minute)
	tooSkewedCallAt := now.Add(-4 * time.Minute)

	logText := strings.Join([]string{
		// event = row.End + 200ms (outside [Began, End], inside +/-2m).
		desktopResponseLine(afterEndCallAt.Add(1200*time.Millisecond), "resp-skew-after-end01"),
		// event = row.Began - 200ms (outside [Began, End], inside +/-2m).
		desktopResponseLine(beforeBeganCallAt.Add(-200*time.Millisecond), "resp-skew-pre-began01"),
		// event = row.End + 3m (outside +/-2m -> must still be rejected).
		desktopResponseLine(tooSkewedCallAt.Add(1*time.Second+3*time.Minute), "resp-skew-too-far0001"),
	}, "")
	writeDesktopLog(t, dirs, logText)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-skew", "resp-skew-after-end01", "gemini-4-neon-d", afterEndCallAt, tokens{Input: 50000, Output: 10000})
	writeStep(t, desktop, "conv-skew", "resp-skew-pre-began01", "gemini-4-neon-d", beforeBeganCallAt, tokens{Input: 60000, Output: 12000})
	writeStep(t, desktop, "conv-skew", "resp-skew-too-far0001", "gemini-4-neon-d", tooSkewedCallAt, tokens{Input: 70000, Output: 14000})

	// Pre-persist log proofs before restart.
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs failed: %v", err)
	}
	book := dirs.loadAnchors()
	for _, rawID := range []string{"resp-skew-after-end01", "resp-skew-pre-began01"} {
		proof, ok := book.Proofs[digest(rawID)]
		if !ok || !proof.LogEvent {
			t.Fatalf("expected LogEvent proof for %s, got ok=%v proof=%+v", rawID, ok, proof)
		}
	}

	// Simulate sudden restart rotating language_server.log.
	writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(now.Add(-10*time.Second))))

	// Both End+200ms and Began-200ms calls must be accepted after restart; End+3m must be rejected.
	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, dirs.loadAnchors(), now.Add(-time.Hour), now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls surviving restart within +/-2m skew, got %d (%+v) skips=%v", len(calls), calls, skips)
	}
	if _, ok := calls["resp-skew-after-end01"]; !ok {
		t.Fatalf("missing End+200ms call after restart: %+v", calls)
	}
	if _, ok := calls["resp-skew-pre-began01"]; !ok {
		t.Fatalf("missing Began-200ms call after restart: %+v", calls)
	}
	if _, leaked := calls["resp-skew-too-far0001"]; leaked {
		t.Fatal("call outside +/-2m skew window was wrongly accepted")
	}
	if skips["unverified-conversation"] != 1 {
		t.Fatalf("expected 1 unverified-conversation skip for >2m skewed call, got %v", skips)
	}

	// Hook proofs (LogEvent=false) must retain strict Began <= At <= End semantics.
	strictID := digest("resp-hook-strict-0001")
	strictProof := desktopProof{
		Owner: digest(strictID + account),
		From:  afterEndCallAt.Add(-time.Second).UnixNano(),
		At:    afterEndCallAt.Add(1200 * time.Millisecond).UnixNano(),
		Until: afterEndCallAt.Add(5 * time.Second).UnixNano(),
	}
	strictRow := call{
		ID:    "resp-hook-strict-0001",
		Began: afterEndCallAt,
		At:    afterEndCallAt.Add(time.Second),
		End:   afterEndCallAt.Add(time.Second),
	}
	if strictProof.accepts(strictID, account, strictRow) {
		t.Fatal("non-LogEvent Hook proof must enforce Began <= At <= End")
	}

	// End-to-end sync uploads the 2 valid skewed calls after restart.
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("expected syncRun sent after restart, got %+v uploads=%d", st, len(family.uploads))
	}
}

func TestDesktopProofWatcherFlushesOnActiveFalseTransition(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()

	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	t0 := now.Add(-20 * time.Second)
	call1At := now.Add(-3 * time.Minute)
	call2At := now.Add(-15 * time.Second)

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-flush", "resp-flush-call-00001", "gemini-4-neon-d", call1At, tokens{Input: 40000, Output: 8000})
	writeStep(t, desktop, "conv-flush", "resp-flush-call-00002", "gemini-4-neon-d", call2At, tokens{Input: 50000, Output: 9000})

	// Tick 1 (t0, active=true): persists call 1.
	log1 := desktopResponseLine(call1At.Add(1200*time.Millisecond), "resp-flush-call-00001")
	writeDesktopLog(t, dirs, log1)

	var watcher desktopProofWatcher
	if !watcher.step(dirs, true, t0) {
		t.Fatal("expected initial active tick to persist")
	}
	if _, ok := dirs.loadAnchors().Proofs[digest("resp-flush-call-00001")]; !ok {
		t.Fatal("call 1 proof missing after initial active tick")
	}

	// Tick 2 (t0+10s, active=true): call 2 finishes, still within 30s throttle window.
	log2 := log1 + desktopResponseLine(call2At.Add(1200*time.Millisecond), "resp-flush-call-00002")
	writeDesktopLog(t, dirs, log2)
	if watcher.step(dirs, true, t0.Add(10*time.Second)) {
		t.Fatal("expected active tick within 30s interval to be throttled")
	}
	if _, exists := dirs.loadAnchors().Proofs[digest("resp-flush-call-00002")]; exists {
		t.Fatal("call 2 should not be persisted while throttled")
	}

	// Tick 3 (t0+15s, active=false): AGY exits <30s after call 2 -> true->false transition MUST flush!
	if !watcher.step(dirs, false, t0.Add(15*time.Second)) {
		t.Fatal("expected active true->false transition to trigger final flush")
	}
	if _, ok := dirs.loadAnchors().Proofs[digest("resp-flush-call-00002")]; !ok {
		t.Fatal("call 2 proof missing after active true->false flush")
	}

	// Tick 4 (t0+18s, active=false): remains inactive -> must NOT re-trigger.
	if watcher.step(dirs, false, t0.Add(18*time.Second)) {
		t.Fatal("expected idle false->false tick not to persist")
	}

	// Truncate log to simulate quick restart; both calls must survive and upload.
	writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(now)))
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("expected syncRun sent with flushed calls, got %+v uploads=%d", st, len(family.uploads))
	}
	calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, dirs.loadAnchors(), now.Add(-time.Hour), now)
	if len(calls) != 2 {
		t.Fatalf("expected both calls preserved after quick exit flush, got %d (%+v) skips=%v", len(calls), calls, skips)
	}
}

func TestDesktopPersistLogProofsViewOnlyMemberSurvivesRestart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	callAt := now.Add(-15 * time.Minute)
	writeDesktopLog(t, dirs, desktopResponseLine(callAt.Add(1200*time.Millisecond), "resp-viewonly-pre-001"))

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-vo", "resp-viewonly-pre-001", "gemini-4-neon-d", callAt, tokens{Input: 100000, Output: 20000, Read: 500000})

	grant := testPermit(now)
	member := membership{
		Server:     "https://example.invalid",
		Scope:      scope{},
		redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}

	// View-only member (scope == {}) must pre-persist direct-log proofs.
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs for view-only member failed: %v", err)
	}
	book := dirs.loadAnchors()
	if proof, ok := book.Proofs[digest("resp-viewonly-pre-001")]; !ok || !proof.LogEvent {
		t.Fatalf("expected view-only LogEvent proof persisted, got ok=%v proof=%+v", ok, proof)
	}

	// Rotate/truncate log (simulating AGY Desktop restart before opening panel).
	writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:3499] Starting language server\r\n", desktopStamp(now.Add(-5*time.Second))))

	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	used := 25.0
	report := &familyReport{
		Group:   "Group",
		Now:     now.UnixMilli(),
		Pools:   []memberPool{{Name: "Gemini", Start: reset - week, Reset: reset, Read: now.UnixMilli(), Used: &used}},
		Members: []memberRow{{Name: "Alice", You: true, ViewOnly: true}},
	}
	windows := dirs.scanPersonalReadOnly(t.Context(), member, account, report, nil, now.UnixMilli())
	if len(windows) != 1 || windows[0].Pool != "Gemini" || len(windows[0].Buckets) != 1 || windows[0].Buckets[0].Requests != 1 {
		t.Fatalf("expected view-only personal breakdown to survive restart via persisted proof, got %+v", windows)
	}

	// CLI-only member (Scope.Desktop=false, Scope!=scope{}) must NOT persist desktop log proofs.
	cliDirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, cliDirs, account)
	writeDesktopLog(t, cliDirs, desktopResponseLine(callAt.Add(1200*time.Millisecond), "resp-clionly-skip-001"))
	cliMember := member
	cliMember.Scope = scope{CLI: true}
	if err := cliDirs.save(authorizationFile, cliMember); err != nil {
		t.Fatal(err)
	}
	if err := cliDirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs for CLI-only member failed: %v", err)
	}
	if len(cliDirs.loadAnchors().Proofs) != 0 {
		t.Fatalf("expected 0 desktop proofs for CLI-only member, got %+v", cliDirs.loadAnchors().Proofs)
	}
}

func TestDesktopLogOwnershipTrailingPartialLineAndOverlongLines(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	t1 := now.Add(-10 * time.Minute)
	rootFor := func(t *testing.T) (paths, string) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		return dirs, filepath.Join(dirs.roaming, "Antigravity")
	}

	// 1. Trailing partial applyAuthResult: or [auth-status] without '\n' must NOT wipe seen.
	for _, tc := range []struct {
		name string
		tail string
	}{
		{"partial-applyAuthResult", fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=other", desktopStamp(now.Add(-time.Minute)))},
		{"partial-auth-status", fmt.Sprintf("ERROR: logging before google.Init: I%s 1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token", desktopStamp(now.Add(-time.Minute)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dirs, root := rootFor(t)
			logText := desktopResponseLine(t1.Add(100*time.Millisecond), "resp-desk-partial-001") + tc.tail
			writeDesktopLog(t, dirs, logText)
			res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
			if _, ok := res.verified["resp-desk-partial-001"]; !ok {
				t.Fatalf("trailing partial %s wiped verified response: %+v", tc.name, res)
			}
		})
	}

	// 2. Overlong (>128 KiB) non-auth line does not wipe seen.
	t.Run("overlong-non-auth-line", func(t *testing.T) {
		dirs, root := rootFor(t)
		longNonAuth := fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] %s\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("a", 200<<10))
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(100*time.Millisecond), "resp-desk-long-ok-001")+longNonAuth)
		res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
		if _, ok := res.verified["resp-desk-long-ok-001"]; !ok {
			t.Fatalf("overlong non-auth line wrongly affected ownership: %+v", res)
		}
	})

	// 3. Overlong (>128 KiB) auth-sensitive line conservatively clears seen.
	t.Run("overlong-auth-line-fail-closed", func(t *testing.T) {
		dirs, root := rootFor(t)
		longAuth := fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: %s\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("x", 200<<10))
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(100*time.Millisecond), "resp-desk-long-bad001")+longAuth)
		res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
		if len(res.verified) != 0 {
			t.Fatalf("overlong auth line must fail closed: %+v", res)
		}
	})

	// 4. Overlong (>128 KiB) lines with auth markers AFTER 128 KiB or straddling 128 KiB boundary must fail closed.
	overlongAfterCases := []struct {
		name string
		line string
	}{
		{
			name: "applyAuthResult-after-128k",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] %s applyAuthResult: email=other@example.invalid\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("a", 160<<10)),
		},
		{
			name: "applyAuthResult-straddle-128k",
			line: func() string {
				prefix := fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] ", desktopStamp(t1.Add(time.Minute)))
				pad := desktopLogBufBytes - len(prefix) - 6
				return prefix + strings.Repeat("b", pad) + "applyAuthResult: email=other@example.invalid" + strings.Repeat("c", 1024) + "\r\n"
			}(),
		},
		{
			name: "auth-login-after-128k",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] %s [auth-login] step=started\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("d", 160<<10)),
		},
		{
			name: "has-token-false-straddle-128k",
			line: func() string {
				prefix := fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] ", desktopStamp(t1.Add(time.Minute)))
				pad := desktopLogBufBytes - len(prefix) - 7
				return prefix + strings.Repeat("e", pad) + "has_token=false" + strings.Repeat("f", 1024) + "\r\n"
			}(),
		},
		{
			name: "auth-module-signout-after-128k",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 session_auth.go:42] %s sign_out completed\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("g", 160<<10)),
		},
	}
	for _, tc := range overlongAfterCases {
		t.Run(tc.name, func(t *testing.T) {
			dirs, root := rootFor(t)
			writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(100*time.Millisecond), "resp-desk-long-late01")+tc.line)
			res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
			if len(res.verified) != 0 {
				t.Fatalf("case %s failed open: %+v", tc.name, res)
			}
		})
	}

	// 5. Overlong (>128 KiB) [auth-status] or transient valid=false line after foreign applyAuthResult
	// must NOT reset foreignAuth=false (stay fail-closed for subsequent foreign calls).
	foreignOverlongCases := []struct {
		name string
		line string
	}{
		{
			name: "foreign-kept-across-overlong-auth-status-has-token-true",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=true %s\r\n", desktopStamp(t1.Add(2*time.Minute)), strings.Repeat("h", 160<<10)),
		},
		{
			name: "foreign-kept-across-overlong-transient-valid-false",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 auth_status_telemetry.go:82] [auth-status] ms=9517 net_error=timeout reason=transient rpc=get_auth_status valid=false %s\r\n", desktopStamp(t1.Add(2*time.Minute)), strings.Repeat("v", 160<<10)),
		},
		{
			name: "foreign-kept-across-overlong-auth-status-after-128k",
			line: fmt.Sprintf("ERROR: logging before google.Init: I%s 1 dump.go:1] %s [auth-status] rpc=get_auth_status valid=true\r\n", desktopStamp(t1.Add(2*time.Minute)), strings.Repeat("s", 160<<10)),
		},
	}
	for _, tc := range foreignOverlongCases {
		t.Run(tc.name, func(t *testing.T) {
			dirs, root := rootFor(t)
			tAfter := t1.Add(3 * time.Minute)
			logText := strings.Join([]string{
				fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(t1.Add(time.Minute))),
				tc.line,
				desktopResponseLine(tAfter.Add(100*time.Millisecond), "resp-foreign-after-ol"),
			}, "")
			writeDesktopLog(t, dirs, logText)
			res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
			if len(res.verified) != 0 {
				t.Fatalf("case %s cleared foreignAuth on overlong boundary line: %+v", tc.name, res)
			}
			desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
			writeStep(t, desktop, "conv-foreign-ol", "resp-foreign-after-ol", "gemini-4-neon-d", tAfter, tokens{Input: 10000, Output: 1000})
			calls, _ := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(calls) != 0 {
				t.Fatalf("case %s attributed foreign call after overlong line: %+v", tc.name, calls)
			}
		})
	}

	// 6. Total scan byte budget exceeded must fail closed (empty verified).
	t.Run("scan-byte-budget-fail-closed", func(t *testing.T) {
		origBytes := maxDesktopLogBytes
		maxDesktopLogBytes = 1024
		t.Cleanup(func() { maxDesktopLogBytes = origBytes })
		dirs, root := rootFor(t)
		filler := strings.Repeat(fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:1] %s\r\n", desktopStamp(t1.Add(time.Minute)), strings.Repeat("z", 120)), 16)
		writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(100*time.Millisecond), "resp-desk-budget-0001")+filler)
		res := desktopLogOwnership(root, account, now.Add(-time.Hour), now)
		if len(res.verified) != 0 {
			t.Fatalf("desktopLogOwnership exceeding byte budget must fail closed: %+v", res)
		}
	})
}

func TestRecordDesktopAtTrailingPartialLineRotationAndConcurrency(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	root := filepath.Join(dirs.roaming, "Antigravity")
	logPath := filepath.Join(root, "logs", "language_server.log")

	// 1. PreInvocation on active log ending with trailing partial line, followed by append + new partial tail.
	preTime := now.Add(-2 * time.Minute)
	respTime := now.Add(-time.Minute)
	postTime := now
	writeDesktopLog(t, dirs, fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:1] booted\r\npartial-prefix", desktopStamp(preTime.Add(-time.Minute))))
	if err := dirs.recordDesktopAt(root, account, "conv-stream", 1, 0, "PreInvocation", preTime); err != nil {
		t.Fatalf("PreInvocation on partial-tail log failed: %v", err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("-completed\r\n" + desktopResponseLine(respTime, "resp-hook-stream-0001") + "trailing-half-line")
	_ = f.Close()

	if err := dirs.recordDesktopAt(root, account, "conv-stream", 1, 0, "PostInvocation", postTime); err != nil {
		t.Fatalf("PostInvocation on partial-tail log failed: %v", err)
	}
	book := dirs.loadAnchors()
	if _, ok := book.Proofs[digest("resp-hook-stream-0001")]; !ok {
		t.Fatalf("expected proof for resp-hook-stream-0001, got proofs=%+v", book.Proofs)
	}

	// 2. Log rotation/truncation between PreInvocation and PostInvocation must not record false proof.
	if err := dirs.recordDesktopAt(root, account, "conv-rot", 2, 0, "PreInvocation", preTime); err != nil {
		t.Fatalf("PreInvocation before rotation failed: %v", err)
	}
	writeDesktopLog(t, dirs, desktopResponseLine(respTime, "resp-after-rotate-001"))
	if err := dirs.recordDesktopAt(root, account, "conv-rot", 2, 0, "PostInvocation", postTime); err != nil {
		t.Fatalf("PostInvocation after rotation failed: %v", err)
	}
	if _, leaked := dirs.loadAnchors().Proofs[digest("resp-after-rotate-001")]; leaked {
		t.Fatal("rotated log produced false desktop proof")
	}

	// 3. Concurrent recordDesktopAt and persistDesktopProofs under desktop-evidence.lock lose zero proofs.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 4 {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("resp-conc-proof-%06d", i)
			row := call{
				ID:          id,
				Model:       "gemini-4-neon-d",
				Began:       now.Add(-30 * time.Second),
				At:          now.Add(-20 * time.Second),
				End:         now.Add(-10 * time.Second),
				DesktopRoot: root,
				tokens:      tokens{Input: 1000, Output: 200},
			}
			errs <- dirs.persistDesktopProofs(account, map[string]call{id: row}, now)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- dirs.recordDesktopAt(root, account, fmt.Sprintf("conv-conc-%d", i), i, 0, "PreInvocation", now)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent desktop evidence op failed: %v", err)
		}
	}
	finalBook := dirs.loadAnchors()
	for i := range 4 {
		id := fmt.Sprintf("resp-conc-proof-%06d", i)
		if _, ok := finalBook.Proofs[digest(id)]; !ok {
			t.Fatalf("lost concurrent proof %s", id)
		}
	}
}

func TestDesktopLogStickyForeignAuthAcrossBoundariesUntilSame(t *testing.T) {
	boundaries := []struct {
		name string
		line string
	}{
		{
			name: "auth-login",
			line: "ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=3 step=started\r\n",
		},
		{
			name: "has_token=false",
			line: "ERROR: logging before google.Init: I%s     363 auth_status_telemetry.go:59] [auth-status] rpc=has_auth_token has_token=false\r\n",
		},
		{
			name: "logout",
			line: "ERROR: logging before google.Init: I%s     432 auth.go:99] user initiated logout\r\n",
		},
	}

	for _, tc := range boundaries {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			writeDesktopProfile(t, dirs, account)

			tForeign := now.Add(-20 * time.Minute)
			tBoundary := now.Add(-15 * time.Minute)
			tBlocked := now.Add(-12 * time.Minute)
			tSame := now.Add(-8 * time.Minute)
			tAccepted := now.Add(-5 * time.Minute)

			logText := strings.Join([]string{
				fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(tForeign)),
				fmt.Sprintf(tc.line, desktopStamp(tBoundary)),
				desktopResponseLine(tBlocked.Add(100*time.Millisecond), "resp-blocked-after-b01"),
				fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tSame), account),
				desktopResponseLine(tAccepted.Add(100*time.Millisecond), "resp-accepted-after-s1"),
			}, "")
			writeDesktopLog(t, dirs, logText)

			desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
			writeStep(t, desktop, "conv-sticky", "resp-blocked-after-b01", "gemini-4-neon-d", tBlocked, tokens{Input: 10000, Output: 1000})
			writeStep(t, desktop, "conv-sticky", "resp-accepted-after-s1", "gemini-4-neon-d", tAccepted, tokens{Input: 10000, Output: 1000})

			calls, skips := dirs.evidence(t.Context(), scope{Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if _, leaked := calls["resp-blocked-after-b01"]; leaked {
				t.Fatalf("boundary %s prematurely cleared sticky foreignAuth: calls=%+v", tc.name, calls)
			}
			if _, ok := calls["resp-accepted-after-s1"]; !ok || len(calls) != 1 {
				t.Fatalf("expected only post-desktopAuthSame response after %s, got calls=%+v skips=%v", tc.name, calls, skips)
			}
		})
	}
}

func TestRecordDesktopAtRejectsForeignPrefixAndBoundaries(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	t.Run("foreign prefix blocks hook proof with clean delta", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")

		prefix := strings.Join([]string{
			fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(now.Add(-10*time.Minute))),
			desktopResponseLine(now.Add(-9*time.Minute), "resp-foreign-earlier01"),
		}, "")
		writeDesktopLog(t, dirs, prefix)

		preAt := now.Add(-10 * time.Second)
		if err := dirs.recordDesktopAt(root, account, "conv-hook-f", 1, 1, "PreInvocation", preAt); err != nil {
			t.Fatalf("PreInvocation failed: %v", err)
		}
		if len(dirs.loadAnchors().Pending) != 0 {
			t.Fatalf("expected PreInvocation to skip recording Pending on foreign prefix, got %+v", dirs.loadAnchors().Pending)
		}

		// Delta contains no auth lines, only a ResponseID.
		delta := desktopResponseLine(now.Add(-5*time.Second), "resp-foreign-hook-0001")
		writeDesktopLog(t, dirs, prefix+delta)
		if err := dirs.recordDesktopAt(root, account, "conv-hook-f", 1, 1, "PostInvocation", now); err != nil {
			t.Fatalf("PostInvocation failed: %v", err)
		}
		book := dirs.loadAnchors()
		if len(book.Proofs) != 0 || len(book.Pending) != 0 {
			t.Fatalf("foreign prefix leaked hook proof or left pending: %+v", book)
		}
	})

	t.Run("foreign prefix plus boundary blocks even with pre-existing pending", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")

		prefix := strings.Join([]string{
			fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(now.Add(-10*time.Minute))),
			fmt.Sprintf("ERROR: logging before google.Init: I%s  152716 login_telemetry.go:221] [auth-login] attempt=2 step=started\r\n", desktopStamp(now.Add(-5*time.Minute))),
		}, "")
		preAt := now.Add(-10 * time.Second)
		key := digest(root + "\x00conv-hook-fb\x001\x001")
		seed := anchorBook{
			Login: anchorBinding(account),
			Pending: map[string]desktopInvocation{
				key: {Started: preAt.UnixNano(), Bytes: int64(len(prefix)), Prefix: digest(prefix)},
			},
			Proofs: map[string]desktopProof{},
		}
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dirs.data, anchorFile), seed); err != nil {
			t.Fatal(err)
		}

		delta := desktopResponseLine(now.Add(-5*time.Second), "resp-foreign-bound-001")
		writeDesktopLog(t, dirs, prefix+delta)
		if err := dirs.recordDesktopAt(root, account, "conv-hook-fb", 1, 1, "PostInvocation", now); err != nil {
			t.Fatalf("PostInvocation failed: %v", err)
		}
		book := dirs.loadAnchors()
		if len(book.Proofs) != 0 {
			t.Fatalf("PostInvocation wrote proof despite foreign+boundary prefix: %+v", book.Proofs)
		}
		if len(book.Pending) != 0 {
			t.Fatalf("PostInvocation failed to clean Pending entry: %+v", book.Pending)
		}
	})

	t.Run("clean prefix and foreign-then-same prefix write hook proofs", func(t *testing.T) {
		cases := []struct {
			name   string
			prefix string
			respID string
		}{
			{
				name:   "single-account clean prefix",
				prefix: fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server.go:3499] Starting language server\r\n", desktopStamp(now.Add(-10*time.Minute))),
				respID: "resp-clean-hook-000001",
			},
			{
				name: "foreign then same prefix",
				prefix: strings.Join([]string{
					fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n", desktopStamp(now.Add(-10*time.Minute))),
					fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(now.Add(-5*time.Minute)), account),
				}, ""),
				respID: "resp-recovered-hook-01",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dirs := testPaths(t)
				stubIdentity(t, account)
				writeDesktopProfile(t, dirs, account)
				root := filepath.Join(dirs.roaming, "Antigravity")

				writeDesktopLog(t, dirs, tc.prefix)
				preAt := now.Add(-10 * time.Second)
				if err := dirs.recordDesktopAt(root, account, "conv-ok", 1, 1, "PreInvocation", preAt); err != nil {
					t.Fatalf("PreInvocation failed: %v", err)
				}
				writeDesktopLog(t, dirs, tc.prefix+desktopResponseLine(now.Add(-5*time.Second), tc.respID))
				if err := dirs.recordDesktopAt(root, account, "conv-ok", 1, 1, "PostInvocation", now); err != nil {
					t.Fatalf("PostInvocation failed: %v", err)
				}
				book := dirs.loadAnchors()
				if len(book.Pending) != 0 {
					t.Fatalf("expected Pending to be cleared after PostInvocation, got %+v", book.Pending)
				}
				id := digest(tc.respID)
				if p, ok := book.Proofs[id]; !ok || p.Owner != digest(id+account) {
					t.Fatalf("expected proof for %s, got %+v", tc.respID, book.Proofs)
				}
			})
		}
	})
}

func seedDesktopAuthMember(t *testing.T, dirs paths, now time.Time) {
	t.Helper()
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: testPermit(now),
			Upload: strings.Repeat("d", 64),
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatalf("save authorization: %v", err)
	}
}

func TestPersistDesktopLogProofsPreservesExistingAnchorsWithoutDeadlock(t *testing.T) {
	stubAuditSources(t, nil, winINetProxyConfig{})
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	seedDesktopAuthMember(t, dirs, now)

	// Pre-seed anchors.json with existing Pending and Proofs entries.
	existingPendingKey := digest("existing-pending-key")
	existingProofID := digest("resp-existing-proof-0001")
	seedBook := anchorBook{
		Login: anchorBinding(account),
		Pending: map[string]desktopInvocation{
			existingPendingKey: {
				Started: now.Add(-5 * time.Minute).UnixNano(),
				Bytes:   256,
				Prefix:  digest("existing-prefix"),
			},
		},
		Proofs: map[string]desktopProof{
			existingProofID: {
				Owner: digest(existingProofID + account),
				From:  now.Add(-10 * time.Minute).UnixNano(),
				At:    now.Add(-9 * time.Minute).UnixNano(),
				Until: now.Add(-8 * time.Minute).UnixNano(),
			},
		},
	}
	if err := dirs.save(anchorFile, seedBook); err != nil {
		t.Fatalf("seed anchors.json: %v", err)
	}

	newRespID := "resp-new-log-proof-00001"
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), newRespID))

	start := time.Now()
	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= time.Second {
		t.Fatalf("persistDesktopLogProofs blocked for %v (expected < 1s; possible lock self-deadlock)", elapsed)
	}

	book := dirs.loadAnchors()
	if book.Login != anchorBinding(account) {
		t.Fatalf("unexpected anchor login binding: got %q, want %q", book.Login, anchorBinding(account))
	}
	if _, ok := book.Pending[existingPendingKey]; !ok {
		t.Fatalf("existing Pending entry was wiped by persistDesktopLogProofs: %+v", book.Pending)
	}
	if _, ok := book.Proofs[existingProofID]; !ok {
		t.Fatalf("existing Proof entry was wiped by persistDesktopLogProofs: %+v", book.Proofs)
	}
	if p, ok := book.Proofs[digest(newRespID)]; !ok || !p.LogEvent {
		t.Fatalf("new desktop log proof missing after persistDesktopLogProofs: ok=%v proof=%+v", ok, p)
	}
}

func TestPersistDesktopLogProofsEncryptsAnchorsAndFailsClosedOnTamper(t *testing.T) {
	stubAuditSources(t, nil, winINetProxyConfig{})
	stubAuthenticatedSealer(t)
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	// Start from a valid legacy full-plaintext directory on Unix (where both
	// membership.dat and anchors.json are legacy plaintext before one-shot
	// migration + sealing), or from sealed storage on Windows (where an already
	// encrypted membership.dat intentionally blocks plaintext anchors.json).
	legacyProofID := digest("resp-legacy-plain-000001")
	legacyBook := anchorBook{
		Login:   anchorBinding(account),
		Pending: map[string]desktopInvocation{},
		Proofs: map[string]desktopProof{
			legacyProofID: {
				Owner: digest(legacyProofID + account),
				From:  now.Add(-15 * time.Minute).UnixNano(),
				At:    now.Add(-14 * time.Minute).UnixNano(),
				Until: now.Add(-13 * time.Minute).UnixNano(),
			},
		},
	}
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		seedDesktopAuthMember(t, dirs, now)
		if err := dirs.save(anchorFile, legacyBook); err != nil {
			t.Fatal(err)
		}
	} else {
		member := membership{
			Server: "https://example.invalid",
			Scope:  scope{CLI: true, Desktop: true},
			redemption: redemption{
				Permit: testPermit(now),
				Upload: strings.Repeat("d", 64),
			},
		}
		if err := writeJSON(filepath.Join(dirs.data, authorizationFile), member); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dirs.data, anchorFile), legacyBook); err != nil {
			t.Fatal(err)
		}
	}

	newRespID := "resp-encrypted-log-00001"
	writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), newRespID))

	if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
		t.Fatalf("persistDesktopLogProofs failed: %v", err)
	}

	anchorPath := filepath.Join(dirs.data, anchorFile)
	raw, err := os.ReadFile(anchorPath)
	if err != nil {
		t.Fatalf("read anchors.json: %v", err)
	}
	if json.Valid(raw) {
		t.Fatal("anchors.json written by persistDesktopLogProofs is plaintext JSON")
	}
	if runtime.GOOS != "windows" && !bytes.HasPrefix(raw, []byte{'A', 'G', 'Y', 'E', 'N', 'V', 0x00}) {
		t.Fatalf("expected Unix AEAD envelope header on anchors.json, got prefix %x", raw[:min(len(raw), 8)])
	}
	for _, needle := range []string{`"proofs"`, `"pending"`, `"login"`, digest(newRespID), legacyProofID} {
		if strings.Contains(string(raw), needle) {
			t.Fatalf("anchors.json leaked plaintext token %q on disk", needle)
		}
	}

	// Valid ciphertext loads both legacy migrated proof and new log proof.
	book := dirs.loadAnchors()
	if _, ok := book.Proofs[legacyProofID]; !ok {
		t.Fatalf("legacy proof lost during encrypted migration: %+v", book.Proofs)
	}
	if _, ok := book.Proofs[digest(newRespID)]; !ok {
		t.Fatalf("new log proof missing from encrypted anchors.json: %+v", book.Proofs)
	}

	// Tamper with ciphertext and confirm loadAnchors fails closed.
	flipLastByte(t, anchorPath)
	tampered := dirs.loadAnchors()
	if len(tampered.Proofs) != 0 || len(tampered.Pending) != 0 || tampered.Login != "" {
		t.Fatalf("tampered anchors.json loaded instead of failing closed: %+v", tampered)
	}
}

func TestPersistDesktopLogProofsAndRecordDesktopAtGuardedConcurrency(t *testing.T) {
	stubAuditSources(t, nil, winINetProxyConfig{})
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)
	seedDesktopAuthMember(t, dirs, now)

	root := filepath.Join(dirs.roaming, "Antigravity")
	logIDs := []string{
		"resp-conc-log-proof-0001",
		"resp-conc-log-proof-0002",
		"resp-conc-log-proof-0003",
	}
	var logBuilder strings.Builder
	for i, id := range logIDs {
		logBuilder.WriteString(desktopResponseLine(now.Add(-time.Duration(i+1)*time.Minute), id))
	}
	writeDesktopLog(t, dirs, logBuilder.String())

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for i := range workers {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{})
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- dirs.recordDesktopAtGuarded(
				context.Background(),
				root,
				nil,
				account,
				fmt.Sprintf("conv-conc-guard-%d", i),
				i,
				0,
				"PreInvocation",
				now,
			)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent desktop anchor operation failed: %v", err)
		}
	}

	finalBook := dirs.loadAnchors()
	for _, id := range logIDs {
		if _, ok := finalBook.Proofs[digest(id)]; !ok {
			t.Fatalf("lost concurrent desktop log proof %s; proofs=%+v", id, finalBook.Proofs)
		}
	}
	for i := range workers {
		key := digest(root + "\x00" + fmt.Sprintf("conv-conc-guard-%d", i) + "\x00" + fmt.Sprintf("%d", i) + "\x000")
		if _, ok := finalBook.Pending[key]; !ok {
			t.Fatalf("lost concurrent PreInvocation pending entry %d; pending=%+v", i, finalBook.Pending)
		}
	}
}

func TestDesktopAnchorPersistenceBlockedByProxyEnvOrHostsHijack(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{
			name: "endpoint-override-env",
			setup: func(t *testing.T) {
				stubAuditSources(t, nil, winINetProxyConfig{})
				t.Setenv("CODE_ASSIST_ENDPOINT", "https://proxy.example.invalid")
			},
		},
		{
			name: "hosts-hijack",
			setup: func(t *testing.T) {
				stubAuditSources(t, []byte("127.0.0.1 daily-cloudcode-pa.googleapis.com\n"), winINetProxyConfig{})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			writeDesktopProfile(t, dirs, account)
			seedDesktopAuthMember(t, dirs, now)

			root := filepath.Join(dirs.roaming, "Antigravity")
			writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-blocked-proxy-00001"))

			tc.setup(t)

			seen := map[string]desktopLogStamp{}
			if err := dirs.persistDesktopLogProofs(now, seen); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("persistDesktopLogProofs: got err=%v, want %v", err, proxyEnvBlocked)
			}
			if len(seen) != 0 {
				t.Fatalf("persistDesktopLogProofs updated seenLogs while blocked: %+v", seen)
			}
			if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-blocked", 1, 0, "PreInvocation", now); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("recordDesktopAtGuarded: got err=%v, want %v", err, proxyEnvBlocked)
			}
			row := call{
				ID:          "resp-blocked-proxy-00001",
				Model:       "gemini-4-neon-d",
				Began:       now.Add(-3 * time.Minute),
				At:          now.Add(-2 * time.Minute),
				End:         now.Add(-1 * time.Minute),
				DesktopRoot: root,
				tokens:      tokens{Input: 1000, Output: 200},
			}
			if err := dirs.persistDesktopProofsContext(context.Background(), account, map[string]call{row.ID: row}, now); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("persistDesktopProofsContext: got err=%v, want %v", err, proxyEnvBlocked)
			}
			if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected anchors.json not to be created while blocked, stat err=%v", err)
			}

			// Verify existing anchors.json is not modified while blocked either.
			stubAuditSources(t, nil, winINetProxyConfig{})
			t.Setenv("CODE_ASSIST_ENDPOINT", "")
			seedBook := anchorBook{
				Login:   anchorBinding(account),
				Pending: map[string]desktopInvocation{},
				Proofs: map[string]desktopProof{
					digest("resp-preexisting-ok-0001"): {
						Owner: digest(digest("resp-preexisting-ok-0001") + account),
						From:  now.Add(-10 * time.Minute).UnixNano(),
						At:    now.Add(-9 * time.Minute).UnixNano(),
						Until: now.Add(-8 * time.Minute).UnixNano(),
					},
				},
			}
			if err := dirs.save(anchorFile, seedBook); err != nil {
				t.Fatal(err)
			}
			beforeRaw, err := os.ReadFile(filepath.Join(dirs.data, anchorFile))
			if err != nil {
				t.Fatal(err)
			}

			tc.setup(t)
			if err := dirs.persistDesktopLogProofs(now, seen); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("persistDesktopLogProofs (existing anchors): got err=%v, want %v", err, proxyEnvBlocked)
			}
			if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-blocked-2", 2, 0, "PreInvocation", now); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("recordDesktopAtGuarded (existing anchors): got err=%v, want %v", err, proxyEnvBlocked)
			}
			afterRaw, err := os.ReadFile(filepath.Join(dirs.data, anchorFile))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(beforeRaw, afterRaw) {
				t.Fatal("anchors.json was modified while proxy/hosts block was active")
			}

			// Once the block clears, seenLogs was not advanced so the log is scanned and persisted.
			stubAuditSources(t, nil, winINetProxyConfig{})
			t.Setenv("CODE_ASSIST_ENDPOINT", "")
			if err := dirs.persistDesktopLogProofs(now, seen); err != nil {
				t.Fatalf("persistDesktopLogProofs after unblock failed: %v", err)
			}
			if _, ok := dirs.loadAnchors().Proofs[digest("resp-blocked-proxy-00001")]; !ok {
				t.Fatal("expected desktop log proof to be persisted after proxy block cleared")
			}
		})
	}
}

func TestPersistDesktopLogEntriesGuardBlocksAfterFullAndSingleSlotStop(t *testing.T) {
	stubAuditSources(t, nil, winINetProxyConfig{})

	t.Run("full stop rejects stale persistDesktopLogEntries and skips seenLogs", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		seedDesktopAuthMember(t, dirs, now)

		root := filepath.Join(dirs.roaming, "Antigravity")
		respID := "resp-stale-full-stop-001"
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), respID))

		store, _, err := dirs.loadMemberships()
		if err != nil {
			t.Fatalf("loadMemberships: %v", err)
		}
		_, slot, ok := store.slotForLogin(account)
		if !ok {
			t.Fatal("expected membership slot before stop")
		}
		member := slot.Member
		guard := func(d paths) error { return d.guard(member, account, now) }

		// Confirm initial log proof persistence works while member is active.
		seen := map[string]desktopLogStamp{}
		if err := dirs.persistDesktopLogProofs(now, seen); err != nil {
			t.Fatalf("initial persistDesktopLogProofs failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); err != nil {
			t.Fatalf("expected anchors.json before stop: %v", err)
		}

		// Execute full logout.
		if st := dirs.stopWithConsent(true); st.State != "off" {
			t.Fatalf("stopWithConsent failed: %+v", st)
		}
		if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("anchors.json still exists after stop: %v", err)
		}

		// A stale persistDesktopLogEntries call with the pre-stop guard must fail
		// and must not recreate anchors.json even though desktop login is unchanged.
		verified := map[string]time.Time{
			respID: now.Add(-2 * time.Minute),
		}
		if err := dirs.persistDesktopLogEntries(context.Background(), root, guard, account, anchorBinding(account), verified, now); err == nil {
			t.Fatal("expected stale persistDesktopLogEntries to fail guard after full stop")
		}
		if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("anchors.json was recreated after full stop: %v", err)
		}

		// Calling persistDesktopLogProofs after stop must also fail without updating seenLogs.
		postStopSeen := map[string]desktopLogStamp{}
		if err := dirs.persistDesktopLogProofs(now, postStopSeen); err == nil {
			t.Fatal("expected persistDesktopLogProofs to fail after full stop")
		}
		if len(postStopSeen) != 0 {
			t.Fatalf("persistDesktopLogProofs updated seenLogs after stop: %+v", postStopSeen)
		}
	})

	t.Run("single-slot stop rejects stale persistDesktopLogEntries and preserves remaining slot", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)

		const acctA = "alice@example.invalid"
		const acctB = "bob@example.invalid"

		famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-log-guard")
		srvA := httptest.NewServer(famA)
		t.Cleanup(srvA.Close)

		famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-log-guard")
		srvB := httptest.NewServer(famB)
		t.Cleanup(srvB.Close)

		root := filepath.Join(dirs.roaming, "Antigravity")

		// Join Account A and persist an anchor proof for A.
		stubIdentity(t, acctA)
		writeDesktopProfile(t, dirs, acctA)
		inviteA := srvA.URL + "#" + famA.secret + famA.permit.Code
		if st, err := dirs.join(inviteA, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
			t.Fatalf("join A failed: st=%+v err=%v", st, err)
		}
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-3*time.Minute), "resp-slot-a-initial-0001"))
		if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
			t.Fatalf("persistDesktopLogProofs A failed: %v", err)
		}

		// Join Account B and persist an anchor proof for B.
		stubIdentity(t, acctB)
		writeDesktopProfile(t, dirs, acctB)
		inviteB := srvB.URL + "#" + famB.secret + famB.permit.Code
		if st, err := dirs.join(inviteB, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
			t.Fatalf("join B failed: st=%+v err=%v", st, err)
		}
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-slot-b-initial-0001"))
		if err := dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{}); err != nil {
			t.Fatalf("persistDesktopLogProofs B failed: %v", err)
		}

		// Switch desktop back to Account A and capture A's member & guard before stopping slot A.
		stubIdentity(t, acctA)
		writeDesktopProfile(t, dirs, acctA)
		store, _, err := dirs.loadMemberships()
		if err != nil {
			t.Fatalf("loadMemberships: %v", err)
		}
		_, slotA, ok := store.slotForLogin(acctA)
		if !ok {
			t.Fatal("expected slot A before single-slot stop")
		}
		guardA := func(d paths) error { return d.guard(slotA.Member, acctA, now) }

		// Remove only slot A via stopTargetWithConsent.
		if st := dirs.stopTargetWithConsent(true, acctA, false); st.State != "off" {
			t.Fatalf("stopTargetWithConsent(A) failed: %+v", st)
		}

		// Stale persistDesktopLogEntries for A must fail guard and not resurrect A's anchor account.
		verifiedA := map[string]time.Time{
			"resp-slot-a-stale-000002": now.Add(-time.Minute),
		}
		if err := dirs.persistDesktopLogEntries(context.Background(), root, guardA, acctA, anchorBinding(acctA), verifiedA, now); err == nil {
			t.Fatal("expected stale persistDesktopLogEntries to fail guard after single-slot stop")
		}

		book := dirs.loadAnchors()
		if _, leaked := book.Accounts[anchorBinding(acctA)]; leaked {
			t.Fatalf("slot A anchor account was resurrected after single-slot stop: %+v", book.Accounts[anchorBinding(acctA)])
		}
		acctBAnchor, okB := book.Accounts[anchorBinding(acctB)]
		if !okB || len(acctBAnchor.Proofs) == 0 {
			t.Fatalf("slot B anchor proofs were not preserved after stopping slot A: %+v", book.Accounts)
		}
	})

	t.Run("concurrent persistDesktopLogProofs and stop completes without deadlock", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		seedDesktopAuthMember(t, dirs, now)
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-conc-stop-log-00001"))

		done := make(chan struct{})
		go func() {
			defer close(done)
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 5 {
						_ = dirs.persistDesktopLogProofs(now, map[string]desktopLogStamp{})
					}
				}()
			}
			if st := dirs.stopWithConsent(true); st.State != "off" {
				t.Errorf("concurrent stopWithConsent failed: %+v", st)
			}
			wg.Wait()
		}()

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("concurrent persistDesktopLogProofs and stopWithConsent deadlocked")
		}

		// After all concurrent workers and stop finish, anchors.json must not exist.
		if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("anchors.json resurrected during concurrent stop: %v", err)
		}
	})
}

func TestHashDesktopLogCompletePrefixOverlongTrailingPartialAndCompleteLines(t *testing.T) {
	sha256Hex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}

	t.Run("complete_prefix_followed_by_overlong_trailing_partial_line", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		stubAuditSources(t, nil, winINetProxyConfig{})

		root := filepath.Join(dirs.roaming, "Antigravity")
		logPath := filepath.Join(root, "logs", "language_server.log")

		completePrefix := desktopResponseLine(now.Add(-2*time.Minute), "resp-before-overlong-eof1")
		// Overlong (>128 KiB) unterminated trailing line containing foreign/boundary keywords.
		overlongPartial := fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, [auth-login] payload=%s",
			desktopStamp(now.Add(-time.Minute)), strings.Repeat("x", desktopLogBufBytes+4096))
		writeDesktopLog(t, dirs, completePrefix+overlongPartial)

		gotBytes, gotDigest, gotState, err := hashDesktopLogCompletePrefix(logPath, account)
		if err != nil {
			t.Fatalf("hashDesktopLogCompletePrefix returned unexpected error: %v", err)
		}
		if gotBytes != int64(len(completePrefix)) {
			t.Fatalf("completeBytes = %d, want %d", gotBytes, len(completePrefix))
		}
		if wantDigest := sha256Hex(completePrefix); gotDigest != wantDigest {
			t.Fatalf("prefixDigest = %s, want %s", gotDigest, wantDigest)
		}
		if gotState != desktopAuthDefaultTrusted {
			t.Fatalf("authState = %v, want %v (uncommitted partial line must not advance authState)", gotState, desktopAuthDefaultTrusted)
		}

		// PreInvocation must succeed and persist acct.Pending anchored at the complete prefix.
		if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-overlong-eof", 1, 0, "PreInvocation", now); err != nil {
			t.Fatalf("recordDesktopAtGuarded PreInvocation failed: %v", err)
		}
		key := digest(root + "\x00conv-overlong-eof\x001\x000")
		book := dirs.loadAnchors()
		acct := book.Accounts[anchorBinding(account)]
		pending, ok := acct.Pending[key]
		if !ok {
			t.Fatalf("expected acct.Pending[%s] to be saved, got %+v", key, acct.Pending)
		}
		if pending.Bytes != int64(len(completePrefix)) || pending.Prefix != sha256Hex(completePrefix) {
			t.Fatalf("unexpected pending anchor: got %+v, want bytes=%d prefix=%s", pending, len(completePrefix), sha256Hex(completePrefix))
		}

		// Once the overlong foreign line flushes '\n' and a subsequent response arrives,
		// PostInvocation verifies the delta and rejects the response due to the foreign line.
		postAt := now.Add(2 * time.Second)
		writeDesktopLog(t, dirs, completePrefix+overlongPartial+"\r\n"+desktopResponseLine(now.Add(time.Second), "resp-after-foreign-flush1"))
		if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-overlong-eof", 1, 0, "PostInvocation", postAt); err != nil {
			t.Fatalf("recordDesktopAtGuarded PostInvocation failed: %v", err)
		}
		afterBook := dirs.loadAnchors()
		afterAcct := afterBook.Accounts[anchorBinding(account)]
		if _, leaked := afterAcct.Proofs[digest("resp-after-foreign-flush1")]; leaked {
			t.Fatal("foreign overlong line flushed before PostInvocation must block proof creation")
		}
	})

	t.Run("only_overlong_trailing_partial_line_returns_no_evidence", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		stubAuditSources(t, nil, winINetProxyConfig{})

		root := filepath.Join(dirs.roaming, "Antigravity")
		logPath := filepath.Join(root, "logs", "language_server.log")
		writeDesktopLog(t, dirs, strings.Repeat("a", desktopLogBufBytes+8192))

		gotBytes, _, _, err := hashDesktopLogCompletePrefix(logPath, account)
		if !errors.Is(err, noEvidence) || gotBytes != 0 {
			t.Fatalf("expected noEvidence with completeBytes=0, got bytes=%d err=%v", gotBytes, err)
		}
		if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-only-partial", 1, 0, "PreInvocation", now); !errors.Is(err, noEvidence) {
			t.Fatalf("expected PreInvocation to return noEvidence, got %v", err)
		}
	})

	t.Run("overlong_complete_line_hashed_and_advances_auth_state", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)

		root := filepath.Join(dirs.roaming, "Antigravity")
		logPath := filepath.Join(root, "logs", "language_server.log")

		prefix := desktopResponseLine(now.Add(-3*time.Minute), "resp-before-overlong-ok01")
		overlongBenign := fmt.Sprintf("ERROR: logging before google.Init: I%s       1 worker.go:12] blob=%s\n",
			desktopStamp(now.Add(-2*time.Minute)), strings.Repeat("b", desktopLogBufBytes+4096))
		suffix := desktopResponseLine(now.Add(-time.Minute), "resp-after-overlong-ok001")
		overlongTail := "tail=" + strings.Repeat("z", desktopLogBufBytes+2048)

		// Complete overlong benign line followed by another complete line and an overlong partial tail.
		completePart := prefix + overlongBenign + suffix
		writeDesktopLog(t, dirs, completePart+overlongTail)

		gotBytes, gotDigest, gotState, err := hashDesktopLogCompletePrefix(logPath, account)
		if err != nil {
			t.Fatalf("hashDesktopLogCompletePrefix failed: %v", err)
		}
		if gotBytes != int64(len(completePart)) {
			t.Fatalf("completeBytes = %d, want %d", gotBytes, len(completePart))
		}
		if wantDigest := sha256Hex(completePart); gotDigest != wantDigest {
			t.Fatalf("prefixDigest = %s, want %s", gotDigest, wantDigest)
		}
		if gotState != desktopAuthDefaultTrusted {
			t.Fatalf("authState = %v, want %v", gotState, desktopAuthDefaultTrusted)
		}

		// Complete overlong foreign line advances authState to desktopAuthForeignBlocked.
		overlongForeign := fmt.Sprintf("ERROR: logging before google.Init: I%s       1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, pad=%s\n",
			desktopStamp(now.Add(-time.Minute)), strings.Repeat("c", desktopLogBufBytes+4096))
		fullForeign := prefix + overlongForeign
		writeDesktopLog(t, dirs, fullForeign)

		gotBytes, gotDigest, gotState, err = hashDesktopLogCompletePrefix(logPath, account)
		if err != nil {
			t.Fatalf("hashDesktopLogCompletePrefix (foreign) failed: %v", err)
		}
		if gotBytes != int64(len(fullForeign)) || gotDigest != sha256Hex(fullForeign) {
			t.Fatalf("unexpected bytes/digest for overlong foreign line: got (%d, %s), want (%d, %s)", gotBytes, gotDigest, len(fullForeign), sha256Hex(fullForeign))
		}
		if gotState != desktopAuthForeignBlocked {
			t.Fatalf("authState = %v, want %v", gotState, desktopAuthForeignBlocked)
		}
	})
}

func TestAnchorsWritePathsFailClosedOnLoadErrors(t *testing.T) {
	const otherAccount = "other@example.com"

	seedMultiAccountAnchors := func(t *testing.T, dirs paths, now time.Time) (string, string, []byte) {
		t.Helper()
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-live-pre-0001"))

		acctA := anchorBinding(account)
		acctB := anchorBinding(otherAccount)
		idA := digest("resp-seed-anchor-a")
		idB := digest("resp-seed-anchor-b")
		book := anchorBook{
			Accounts: map[string]anchorAccount{
				acctA: {
					Proofs: map[string]desktopProof{
						idA: {
							Owner: digest(idA + account),
							From:  now.Add(-10 * time.Minute).UnixNano(),
							At:    now.Add(-9 * time.Minute).UnixNano(),
							Until: now.Add(-8 * time.Minute).UnixNano(),
						},
					},
				},
				acctB: {
					Proofs: map[string]desktopProof{
						idB: {
							Owner: digest(idB + otherAccount),
							From:  now.Add(-10 * time.Minute).UnixNano(),
							At:    now.Add(-9 * time.Minute).UnixNano(),
							Until: now.Add(-8 * time.Minute).UnixNano(),
						},
					},
				},
			},
		}
		if err := dirs.saveAnchorsUnlocked(book); err != nil {
			t.Fatalf("seed anchors.json: %v", err)
		}
		anchorPath := filepath.Join(dirs.data, anchorFile)
		raw, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatalf("read seeded anchors.json: %v", err)
		}
		return root, anchorPath, raw
	}

	makeDesktopCall := func(root, id string, now time.Time) map[string]call {
		return map[string]call{
			id: {
				ID:          id,
				Model:       "gemini-4-carbon",
				DesktopRoot: root,
				Began:       now.Add(-2 * time.Minute),
				At:          now.Add(-time.Minute),
				End:         now,
				tokens:      tokens{Input: 1000, Output: 500},
			},
		}
	}

	assertAllThreeWritePathsFailAndPreserveBytes := func(t *testing.T, dirs paths, root, anchorPath string, wantBytes []byte, now time.Time) {
		t.Helper()
		if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-fail", 1, 0, "PreInvocation", now); err == nil {
			t.Fatal("recordDesktopAtGuarded succeeded despite load error")
		}
		if err := dirs.persistDesktopProofsContext(context.Background(), account, makeDesktopCall(root, "resp-new-proof", now), now); err == nil {
			t.Fatal("persistDesktopProofsContext succeeded despite load error")
		}
		if err := dirs.persistDesktopLogEntries(context.Background(), root, nil, account, anchorBinding(account), map[string]time.Time{"resp-new-log": now}, now); err == nil {
			t.Fatal("persistDesktopLogEntries succeeded despite load error")
		}
		if wantBytes != nil {
			gotBytes, err := os.ReadFile(anchorPath)
			if err != nil {
				t.Fatalf("anchors.json disappeared or became unreadable: %v", err)
			}
			if !bytes.Equal(wantBytes, gotBytes) {
				t.Fatal("anchors.json bytes were modified despite fail-closed load error")
			}
		}
	}

	t.Run("transient_keystore_outage_preserves_multi_account_history", func(t *testing.T) {
		setOutage := stubTransientKeyStoreOutage(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		root, anchorPath, origBytes := seedMultiAccountAnchors(t, dirs, now)

		setOutage(true)
		assertAllThreeWritePathsFailAndPreserveBytes(t, dirs, root, anchorPath, origBytes, now)
		setOutage(false)

		// After recovery, all historical accounts must remain intact and new writes merge cleanly.
		if err := dirs.persistDesktopProofsContext(context.Background(), account, makeDesktopCall(root, "resp-after-recovery", now), now); err != nil {
			t.Fatalf("persistDesktopProofsContext after recovery failed: %v", err)
		}
		if err := dirs.persistDesktopLogEntries(context.Background(), root, nil, account, anchorBinding(account), map[string]time.Time{"resp-log-after-recovery": now}, now); err != nil {
			t.Fatalf("persistDesktopLogEntries after recovery failed: %v", err)
		}
		if err := dirs.recordDesktopAtGuarded(context.Background(), root, nil, account, "conv-after-recovery", 1, 0, "PreInvocation", now); err != nil {
			t.Fatalf("recordDesktopAtGuarded after recovery failed: %v", err)
		}

		book, _, _, err := dirs.loadAnchorsUnlocked()
		if err != nil {
			t.Fatalf("loadAnchorsUnlocked after recovery failed: %v", err)
		}
		acctA := book.Accounts[anchorBinding(account)]
		acctB := book.Accounts[anchorBinding(otherAccount)]
		if _, ok := acctA.Proofs[digest("resp-seed-anchor-a")]; !ok {
			t.Fatal("original account A proof lost after transient outage")
		}
		if _, ok := acctA.Proofs[digest("resp-after-recovery")]; !ok {
			t.Fatal("new proof from persistDesktopProofsContext missing after recovery")
		}
		if _, ok := acctA.Proofs[digest("resp-log-after-recovery")]; !ok {
			t.Fatal("new proof from persistDesktopLogEntries missing after recovery")
		}
		if len(acctA.Pending) != 1 {
			t.Fatalf("expected 1 pending invocation after recovery, got %d", len(acctA.Pending))
		}
		if _, ok := acctB.Proofs[digest("resp-seed-anchor-b")]; !ok {
			t.Fatal("foreign account B proof lost after transient outage")
		}
	})

	t.Run("corrupted_ciphertext_fails_closed_without_overwrite", func(t *testing.T) {
		stubAuthenticatedSealer(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		root, anchorPath, _ := seedMultiAccountAnchors(t, dirs, now)

		flipLastByte(t, anchorPath)
		tamperedBytes, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatal(err)
		}
		assertAllThreeWritePathsFailAndPreserveBytes(t, dirs, root, anchorPath, tamperedBytes, now)
	})

	t.Run("io_read_failure_fails_closed_without_overwrite", func(t *testing.T) {
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)
			root, anchorPath, origBytes := seedMultiAccountAnchors(t, dirs, now)

			if err := os.Chmod(anchorPath, 0000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(anchorPath, 0600) })

			assertAllThreeWritePathsFailAndPreserveBytes(t, dirs, root, anchorPath, nil, now)

			if err := os.Chmod(anchorPath, 0600); err != nil {
				t.Fatal(err)
			}
			afterBytes, err := os.ReadFile(anchorPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(origBytes, afterBytes) {
				t.Fatal("anchors.json bytes changed after chmod 0000 read failure")
			}
		}

		// Cross-platform I/O read failure: file exceeding maxProtectedFileBytes.
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-oversize-0001"))
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		anchorPath := filepath.Join(dirs.data, anchorFile)
		oversized := bytes.Repeat([]byte("x"), maxProtectedFileBytes+16)
		if err := os.WriteFile(anchorPath, oversized, 0600); err != nil {
			t.Fatal(err)
		}
		assertAllThreeWritePathsFailAndPreserveBytes(t, dirs, root, anchorPath, oversized, now)
	})

	t.Run("empty_legacy_plaintext_returns_invalidStorage_and_fails_closed", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		writeDesktopLog(t, dirs, desktopResponseLine(now.Add(-2*time.Minute), "resp-empty-legacy-01"))
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		anchorPath := filepath.Join(dirs.data, anchorFile)
		emptyPlain := []byte("{}")
		if err := os.WriteFile(anchorPath, emptyPlain, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := dirs.loadAnchorsUnlocked(); !errors.Is(err, invalidStorage) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("loadAnchorsUnlocked on empty legacy plaintext = %v, want invalidStorage", err)
		}
		assertAllThreeWritePathsFailAndPreserveBytes(t, dirs, root, anchorPath, emptyPlain, now)
	})

	t.Run("concurrent_read_write_with_transient_outage", func(t *testing.T) {
		setOutage := stubTransientKeyStoreOutage(t)
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		root, _, _ := seedMultiAccountAnchors(t, dirs, now)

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
				_ = dirs.loadAnchorsContext(context.Background())
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_ = dirs.persistDesktopProofsContext(context.Background(), account, makeDesktopCall(root, fmt.Sprintf("resp-conc-proof-%d", i), now), now)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_ = dirs.persistDesktopLogEntries(context.Background(), root, nil, account, anchorBinding(account), map[string]time.Time{fmt.Sprintf("resp-conc-log-%d", i): now}, now)
			}
		}()
		wg.Wait()
		setOutage(false)

		book, _, _, err := dirs.loadAnchorsUnlocked()
		if err != nil {
			t.Fatalf("loadAnchorsUnlocked after concurrent test failed: %v", err)
		}
		if _, ok := book.Accounts[anchorBinding(account)].Proofs[digest("resp-seed-anchor-a")]; !ok {
			t.Fatal("account A seed proof lost during concurrent transient outages")
		}
		if _, ok := book.Accounts[anchorBinding(otherAccount)].Proofs[digest("resp-seed-anchor-b")]; !ok {
			t.Fatal("account B seed proof lost during concurrent transient outages")
		}
	})
}

func TestDesktopLogOwnershipPropagatesRejectedAndEvictsCachedCalls(t *testing.T) {
	const otherAccount = "other@example.invalid"
	now := time.Now().Truncate(time.Second)
	since := now.Add(-time.Hour)
	tValid := now.Add(-20 * time.Minute)
	tForeign := now.Add(-15 * time.Minute)
	tSelfAfter := now.Add(-10 * time.Minute)

	t.Run("foreign_blocked_id_propagates_to_rejectedIDs_and_evicts_cached_record", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		desktop := filepath.Join(dirs.home, ".gemini", "antigravity")

		// Seed local verified calls cache with both a legitimate cached call and a call
		// that will be identified as belonging to a foreign account in language_server.log.
		seed := map[string]call{
			"resp-desk-keep-cached": {
				ID:     "resp-desk-keep-cached",
				Model:  "gemini-4-neon",
				At:     tValid,
				Began:  tValid,
				End:    tValid.Add(time.Second),
				tokens: tokens{Input: 1000, Output: 200},
			},
			"resp-desk-foreign-evict": {
				ID:     "resp-desk-foreign-evict",
				Model:  "gemini-4-neon",
				At:     tForeign,
				Began:  tForeign,
				End:    tForeign.Add(time.Second),
				tokens: tokens{Input: 2000, Output: 300},
			},
		}
		if merged := dirs.mergeAndPersistVerifiedCalls(account, seed, nil, since, now); len(merged) != 2 {
			t.Fatalf("expected 2 seeded cached calls, got %+v", merged)
		}

		// Standalone desktop language_server.log shows a foreign applyAuthResult block
		// containing resp-desk-foreign-evict, followed by self applyAuthResult and resp-desk-self-after.
		logText := strings.Join([]string{
			fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tForeign.Add(-time.Minute)), otherAccount),
			desktopResponseLine(tForeign.Add(100*time.Millisecond), "resp-desk-foreign-evict"),
			fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tSelfAfter.Add(-time.Minute)), account),
			desktopResponseLine(tSelfAfter.Add(100*time.Millisecond), "resp-desk-self-after"),
		}, "")
		writeDesktopLog(t, dirs, logText)

		res := desktopLogOwnership(root, account, since, now)
		if !res.rejected["resp-desk-foreign-evict"] {
			t.Fatalf("expected resp-desk-foreign-evict in desktopLogOwnership.rejected, got %+v", res)
		}
		if _, ok := res.verified["resp-desk-foreign-evict"]; ok {
			t.Fatalf("foreign-blocked ID must not appear in desktopLogOwnership.verified: %+v", res)
		}
		if _, ok := res.verified["resp-desk-self-after"]; !ok {
			t.Fatalf("expected resp-desk-self-after in desktopLogOwnership.verified, got %+v", res)
		}

		writeStep(t, desktop, "conv-foreign", "resp-desk-foreign-evict", "gemini-4-neon", tForeign, tokens{Input: 2000, Output: 300})
		writeStep(t, desktop, "conv-self", "resp-desk-self-after", "gemini-4-neon", tSelfAfter, tokens{Input: 1500, Output: 250})

		live, skips, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{Desktop: true}, account, anchorBook{}, since, now)
		if !rejectedIDs["resp-desk-foreign-evict"] {
			t.Fatalf("expected evidenceWithConflicts rejectedIDs to include resp-desk-foreign-evict, got %+v", rejectedIDs)
		}
		if _, ok := live["resp-desk-foreign-evict"]; ok {
			t.Fatalf("foreign-blocked call must not be accepted in live calls: %+v", live)
		}
		if _, ok := live["resp-desk-self-after"]; !ok {
			t.Fatalf("expected self call in live calls, got %+v", live)
		}
		if skips["foreign-owner"] != 1 {
			t.Fatalf("expected foreign-owner=1 skip, got %+v", skips)
		}

		merged := dirs.mergeAndPersistVerifiedCalls(account, live, rejectedIDs, since, now)
		if _, ok := merged["resp-desk-foreign-evict"]; ok {
			t.Fatalf("expected foreign-blocked ID to be evicted from cached verified calls, got %+v", merged)
		}
		if _, ok := merged["resp-desk-keep-cached"]; !ok {
			t.Fatalf("expected legitimate cached call to be preserved, got %+v", merged)
		}
		if _, ok := merged["resp-desk-self-after"]; !ok {
			t.Fatalf("expected new self call in merged verified calls, got %+v", merged)
		}
	})

	t.Run("profile_mismatch_before_and_after_scan_does_not_reject_or_admit", func(t *testing.T) {
		// 1. Pre-scan profile mismatch.
		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, otherAccount)
		root := filepath.Join(dirs.roaming, "Antigravity")
		logText := strings.Join([]string{
			fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tForeign.Add(-time.Minute)), otherAccount),
			desktopResponseLine(tForeign.Add(100*time.Millisecond), "resp-mismatch-pre-01"),
			fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tSelfAfter.Add(-time.Minute)), account),
			desktopResponseLine(tSelfAfter.Add(100*time.Millisecond), "resp-mismatch-pre-self"),
		}, "")
		writeDesktopLog(t, dirs, logText)
		res := desktopLogOwnership(root, account, since, now)
		if len(res.verified) != 0 || len(res.rejected) != 0 {
			t.Fatalf("pre-scan profile mismatch must return empty verified and rejected, got %+v", res)
		}

		// 2. Post-scan profile mismatch (profile changes mid-scan).
		dirs2 := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs2, account)
		root2 := filepath.Join(dirs2.roaming, "Antigravity")
		writeDesktopLog(t, dirs2, logText)
		origOpen := openFile
		t.Cleanup(func() { openFile = origOpen })
		openFile = func(name string) (*os.File, error) {
			f, err := origOpen(name)
			if err == nil && strings.HasSuffix(filepath.ToSlash(name), "/logs/language_server.log") {
				writeDesktopProfile(t, dirs2, otherAccount)
			}
			return f, err
		}
		res2 := desktopLogOwnership(root2, account, since, now)
		if len(res2.verified) != 0 || len(res2.rejected) != 0 {
			t.Fatalf("post-scan profile mismatch must return empty verified and rejected, got %+v", res2)
		}
	})

	t.Run("scan_aborted_does_not_populate_rejected_or_admit", func(t *testing.T) {
		origBytes := maxDesktopLogBytes
		maxDesktopLogBytes = 1024
		t.Cleanup(func() { maxDesktopLogBytes = origBytes })

		dirs := testPaths(t)
		stubIdentity(t, account)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		filler := strings.Repeat(fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server.go:1] %s\r\n", desktopStamp(tSelfAfter), strings.Repeat("z", 120)), 16)
		logText := strings.Join([]string{
			fmt.Sprintf("ERROR: logging before google.Init: I%s 1 server_oauth.go:215] applyAuthResult: email=%s, authMethod=consumer, quotaProject=\r\n", desktopStamp(tForeign.Add(-time.Minute)), otherAccount),
			desktopResponseLine(tForeign.Add(100*time.Millisecond), "resp-aborted-foreign-01"),
			filler,
		}, "")
		writeDesktopLog(t, dirs, logText)

		res := desktopLogOwnership(root, account, since, now)
		if len(res.verified) != 0 || len(res.rejected) != 0 {
			t.Fatalf("aborted scan must return empty verified and rejected, got %+v", res)
		}
	})
}
