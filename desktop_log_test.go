package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		fmt.Sprintf("ERROR: logging before google.Init: I%s  546098 auth_status_telemetry.go:82] [auth-status] ms=5468 net_error=other reason=transient rpc=get_auth_status valid=false\r\n", desktopStamp(now.Add(-2*time.Second))),
		desktopResponseLine(now.Add(-time.Second), "resp-hook-routine-001"),
	}, ""))

	book := anchorBook{Login: anchorBinding(account), Proofs: map[string]desktopProof{}}
	book.addDesktop(routineChunk, account, from, until)
	key := digest("resp-hook-routine-001")
	proof, ok := book.Proofs[key]
	if !ok || proof.Owner != digest(key+account) {
		t.Fatalf("routine [auth-status] wrongly aborted addDesktop: proofs=%+v", book.Proofs)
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
			b.addDesktop(chunk, account, from, until)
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
