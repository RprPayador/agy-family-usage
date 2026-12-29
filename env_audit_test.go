package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func stubAuditSources(t *testing.T, hosts []byte, winINet winINetProxyConfig) {
	t.Helper()
	prevHosts := hostsFileReader
	prevWinINet := winINetProxyProbe
	hostsFileReader = func() ([]byte, error) { return hosts, nil }
	winINetProxyProbe = func() (winINetProxyConfig, error) { return winINet, nil }
	t.Cleanup(func() {
		hostsFileReader = prevHosts
		winINetProxyProbe = prevWinINet
	})
}

func seedVerifiedCall(t *testing.T, dirs paths, now time.Time, responseID string) {
	t.Helper()
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, responseID)
	writeStep(t, cli, "conv-audit", responseID, "gemini-4-neon-d", now.Add(-5*time.Minute), tokens{Input: 1000, Output: 200})
}

func seedVerifiedDesktopCall(t *testing.T, dirs paths, now time.Time, responseID string) {
	t.Helper()
	t1 := now.Add(-4 * time.Minute).Truncate(time.Second)
	writeDesktopProfile(t, dirs, account)
	writeDesktopLog(t, dirs, desktopResponseLine(t1.Add(200*time.Millisecond), responseID))
	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	writeStep(t, desktop, "conv-desktop-audit", responseID, "gemini-4-neon-d", t1, tokens{Input: 2000, Output: 400})
}

func TestEnvSignInOverridesScopedToCLIAndPreserveDesktop(t *testing.T) {
	for _, envName := range agyEnvSignIns {
		t.Run(envName, func(t *testing.T) {
			stubAuditSources(t, nil, winINetProxyConfig{})
			now := time.Now()
			dirs, _, family := joinedPanel(t, now)
			seedVerifiedCall(t, dirs, now, "response-env-signin-cli-1")

			// Whitespace-only values must NOT block cliLogin() or dirs.login().
			t.Setenv(envName, "   \t\n  ")
			if got := dirs.login(); got != account {
				t.Fatalf("whitespace-only %s unexpectedly cleared login: got %q, want %q", envName, got, account)
			}
			if got := dirs.cliLogin(); got != account {
				t.Fatalf("whitespace-only %s unexpectedly cleared cliLogin: got %q, want %q", envName, got, account)
			}

			// Non-empty value must clear cliLogin() and block CLI-only syncRun,
			// while preserving dirs.login() for Antigravity Desktop keyring attribution.
			secretVal := "super-secret-value-for-" + envName
			t.Setenv(envName, secretVal)
			if got := dirs.cliLogin(); got != "" {
				t.Fatalf("expected empty cliLogin when %s is set, got %q", envName, got)
			}
			if got := dirs.login(); got != account {
				t.Fatalf("expected dirs.login() to preserve keyring identity %q when %s is set, got %q", account, envName, got)
			}

			// CLI-only evidence must skip CLI sources.
			cliCalls, cliSkips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(cliCalls) != 0 || cliSkips["env-signin-override"] != 1 {
				t.Fatalf("expected CLI evidence skipped under %s, got calls=%d skips=%v", envName, len(cliCalls), cliSkips)
			}

			// CLI-only scope syncRun must stop with identity and 0 uploads.
			st := dirs.syncRun(true)
			if st.State != identityMissing.Error() {
				t.Fatalf("expected state %q for CLI-only scope when %s is set, got %+v", identityMissing.Error(), envName, st)
			}
			if len(family.uploads) != 0 {
				t.Fatalf("expected 0 uploads for CLI-only scope when %s is set, got %d", envName, len(family.uploads))
			}
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), secretVal) {
				t.Fatalf("status JSON leaked secret value for %s: %s", envName, string(raw))
			}

			// Combined CLI+Desktop scope must preserve Desktop attribution and sync normally,
			// skipping only CLI evidence.
			desktopDirs := testPaths(t)
			stubIdentity(t, account)
			desktopFamily := newFakeFamily(now)
			srv := httptest.NewServer(desktopFamily)
			t.Cleanup(srv.Close)
			if _, err := desktopDirs.join(srv.URL+"#"+desktopFamily.secret+desktopFamily.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
				t.Fatal(err)
			}
			cacheQuota(t, desktopDirs, now)
			seedVerifiedCall(t, desktopDirs, now, "response-env-signin-cli-ignored")
			seedVerifiedDesktopCall(t, desktopDirs, now, "response-env-signin-desktop-ok")

			bothCalls, bothSkips := desktopDirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(bothCalls) != 1 || bothCalls["response-env-signin-desktop-ok"].ID == "" {
				t.Fatalf("expected only desktop call to be collected under %s, got %+v", envName, bothCalls)
			}
			if bothSkips["env-signin-override"] != 1 {
				t.Fatalf("expected env-signin-override skip when CLI is skipped under %s, got %v", envName, bothSkips)
			}

			desktopSt := desktopDirs.syncRun(true)
			if desktopSt.State != "sent" {
				t.Fatalf("expected desktop+CLI syncRun to succeed via desktop attribution under %s, got %+v", envName, desktopSt)
			}
			if len(desktopFamily.uploads) != 1 {
				t.Fatalf("expected 1 upload for desktop+CLI scope under %s, got %d", envName, len(desktopFamily.uploads))
			}
			if !slices.Contains(desktopSt.Audit, "env-signin:"+envName) {
				t.Fatalf("expected env-signin:%s in Audit, got %v", envName, desktopSt.Audit)
			}
			desktopRaw, _ := json.Marshal(desktopSt)
			if strings.Contains(string(desktopRaw), secretVal) {
				t.Fatalf("desktop status JSON leaked secret value for %s: %s", envName, string(desktopRaw))
			}
		})
	}
}

func TestAuditBlocksEndpointOverrides(t *testing.T) {
	blockingVars := []struct {
		name      string
		value     string
		wantSkip  string
		wantAudit string
	}{
		{"CODE_ASSIST_ENDPOINT", "https://proxy.example.invalid", "env-endpoint-override", "endpoint-override:CODE_ASSIST_ENDPOINT"},
		{"GOOGLE_GEMINI_BASE_URL", "https://proxy.example.invalid/v1", "env-endpoint-override", "endpoint-override:GOOGLE_GEMINI_BASE_URL"},
		{"GEMINI_API_BASE_URL", "http://127.0.0.1:8080", "env-endpoint-override", "endpoint-override:GEMINI_API_BASE_URL"},
	}

	for _, tc := range blockingVars {
		t.Run(tc.name, func(t *testing.T) {
			stubAuditSources(t, nil, winINetProxyConfig{})
			now := time.Now()
			dirs, _, family := joinedPanel(t, now)
			seedVerifiedCall(t, dirs, now, "response-blocked-1")

			t.Setenv(tc.name, tc.value)

			res := runEnvAudit()
			if !res.Blocked {
				t.Fatalf("expected audit to block when %s is set: %+v", tc.name, res)
			}
			if !slices.Contains(res.Reasons, tc.wantAudit) {
				t.Fatalf("expected reason %q, got %v", tc.wantAudit, res.Reasons)
			}

			// evidence() must refuse collection when blocked.
			calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(calls) != 0 || skips[proxyEnvBlocked.Error()] == 0 {
				t.Fatalf("expected evidence() to block, got calls=%d skips=%v", len(calls), skips)
			}

			// syncRun() must abort before uploading and report proxy-env-blocked.
			st := dirs.syncRun(true)
			if st.State != proxyEnvBlocked.Error() {
				t.Fatalf("expected state %q, got %+v", proxyEnvBlocked.Error(), st)
			}
			if st.Skipped[proxyEnvBlocked.Error()] != 1 || st.Skipped[tc.wantSkip] != 1 {
				t.Fatalf("unexpected skip counts: %+v", st.Skipped)
			}
			if !slices.Contains(st.Audit, tc.wantAudit) {
				t.Fatalf("expected audit summary to include %q, got %v", tc.wantAudit, st.Audit)
			}
			if len(family.uploads) != 0 {
				t.Fatalf("expected 0 uploads when blocked by %s, got %d", tc.name, len(family.uploads))
			}
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), tc.value) {
				t.Fatalf("status JSON leaked raw env value %q: %s", tc.value, string(raw))
			}
		})
	}
}

func TestAuditRecordsCustomCAWithoutBlocking(t *testing.T) {
	caVars := []struct {
		name      string
		value     string
		wantAudit string
	}{
		{"SSL_CERT_FILE", "/opt/conda/ssl/cacert.pem", "custom-ca:SSL_CERT_FILE"},
		{"SSL_CERT_DIR", "/tmp/ca", "custom-ca:SSL_CERT_DIR"},
		{"NODE_EXTRA_CA_CERTS", "/etc/ssl/corp-root.pem", "custom-ca:NODE_EXTRA_CA_CERTS"},
		{"REQUESTS_CA_BUNDLE", "/usr/local/share/ca-bundle.crt", "custom-ca:REQUESTS_CA_BUNDLE"},
	}

	for _, tc := range caVars {
		t.Run(tc.name, func(t *testing.T) {
			stubAuditSources(t, nil, winINetProxyConfig{})
			now := time.Now()
			dirs, _, family := joinedPanel(t, now)
			seedVerifiedCall(t, dirs, now, "response-custom-ca-ok-1")

			t.Setenv(tc.name, tc.value)

			res := runEnvAudit()
			if res.Blocked {
				t.Fatalf("expected custom CA env %s to be non-blocking, got %+v", tc.name, res)
			}
			if !slices.Contains(res.CustomCAVars, tc.name) || !slices.Contains(res.Signals, tc.wantAudit) {
				t.Fatalf("expected %q recorded in CustomCAVars/Signals, got %+v", tc.wantAudit, res)
			}

			// evidence() must still collect verified calls when custom CA env is set.
			calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
			if len(calls) != 1 || skips[proxyEnvBlocked.Error()] != 0 {
				t.Fatalf("expected evidence() to collect call under %s, got calls=%d skips=%v", tc.name, len(calls), skips)
			}

			// syncRun() must succeed and record the non-blocking audit signal without leaking the path.
			st := dirs.syncRun(true)
			if st.State != "sent" {
				t.Fatalf("expected syncRun() to succeed under %s, got %+v", tc.name, st)
			}
			if len(family.uploads) != 1 {
				t.Fatalf("expected 1 upload under %s, got %d", tc.name, len(family.uploads))
			}
			if !slices.Contains(st.Audit, tc.wantAudit) {
				t.Fatalf("expected status.Audit to include %q, got %v", tc.wantAudit, st.Audit)
			}
			if len(family.policyHellos) == 0 || !slices.Contains(family.policyHellos[len(family.policyHellos)-1].Audit, tc.wantAudit) {
				t.Fatalf("expected /v1/policy audit to include %q, got %+v", tc.wantAudit, family.policyHellos)
			}
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), tc.value) {
				t.Fatalf("status JSON leaked raw CA path %q: %s", tc.value, string(raw))
			}
		})
	}
}

func TestPolicyNegotiationProxyEnvBlockedStateFallback(t *testing.T) {
	now := time.Now()
	permit := testPermit(now)
	upload := strings.Repeat("b", 64)

	runCase := func(t *testing.T, acceptProxyBlocked bool, wantStates []string) {
		t.Helper()
		var mu sync.Mutex
		var states []string
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/v1/policy" || req.Method != http.MethodPost {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
			var hello clientHello
			if !strict(body, &hello) {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			states = append(states, hello.State)
			mu.Unlock()
			if hello.State == proxyEnvBlocked.Error() && !acceptProxyBlocked {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			if hello.State != "" && hello.State != proxyEnvBlocked.Error() {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
		}))
		defer server.Close()

		member := membership{
			Server:     server.URL,
			redemption: redemption{Permit: permit, Upload: upload},
		}
		plan, err := member.policy(t.Context(), clientKind, version, proxyEnvBlocked.Error())
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("policy negotiation failed: err=%v plan=%+v", err, plan)
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(states, wantStates) {
			t.Fatalf("policy states = %v, want %v", states, wantStates)
		}
	}

	t.Run("legacy_server_falls_back_to_empty_state", func(t *testing.T) {
		runCase(t, false, []string{"proxy-env-blocked", ""})
	})
	t.Run("upgraded_server_accepts_proxy_env_blocked_directly", func(t *testing.T) {
		runCase(t, true, []string{"proxy-env-blocked"})
	})
}

func TestSyncRunRecoversAfterProxyEnvBlockedAgainstStrictPolicyServer(t *testing.T) {
	runRecovery := func(t *testing.T, baseEnv []string, wantStates []string, wantAudits [][]string) {
		t.Helper()
		stubAuditSources(t, nil, winINetProxyConfig{})
		var currentEnv []string
		prevEnv := environSource
		environSource = func() []string { return slices.Clone(currentEnv) }
		t.Cleanup(func() { environSource = prevEnv })

		now := time.Now()
		dirs := testPaths(t)
		stubIdentity(t, account)
		family := newFakeFamily(now)

		var mu sync.Mutex
		var policyStates []string
		var policyAudits [][]string
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/v1/policy" && req.Method == http.MethodPost {
				body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
				var hello clientHello
				if !strict(body, &hello) {
					rw.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				policyStates = append(policyStates, hello.State)
				policyAudits = append(policyAudits, slices.Clone(hello.Audit))
				mu.Unlock()
				// Mirror legacy strict server: reject "proxy-env-blocked" with HTTP 400.
				if hello.State == proxyEnvBlocked.Error() {
					rw.WriteHeader(http.StatusBadRequest)
					return
				}
				rw.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 240, UploadAllowed: true})
				return
			}
			family.ServeHTTP(rw, req)
		}))
		t.Cleanup(server.Close)

		if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
			t.Fatal(err)
		}
		cacheQuota(t, dirs, now)
		seedVerifiedCall(t, dirs, now, "response-recover-1")

		// 1. Trigger proxy-env-blocked so saved.LastState becomes "proxy-env-blocked"
		// and verify blocked-state /v1/policy reporting degrades cleanly via 400 fallback.
		currentEnv = append(slices.Clone(baseEnv), "CODE_ASSIST_ENDPOINT=https://proxy.example.invalid")
		blockedSt := dirs.syncRun(true)
		if blockedSt.State != proxyEnvBlocked.Error() {
			t.Fatalf("expected proxy-env-blocked, got %+v", blockedSt)
		}
		if blockedSt.Interval != 240 {
			t.Fatalf("expected policy interval 240 after blocked-state fallback, got %d", blockedSt.Interval)
		}

		// 2. Clear the env override and re-sync; policyWithAudit() must converge to ""
		// and apply the server's updated interval & uploadAllowed.
		currentEnv = slices.Clone(baseEnv)
		recoveredSt := dirs.syncRun(true)
		if recoveredSt.State != "sent" {
			t.Fatalf("expected recovery to sent, got %+v", recoveredSt)
		}
		if recoveredSt.Interval != 240 {
			t.Fatalf("expected policy interval 240 after fallback, got %d", recoveredSt.Interval)
		}
		if len(family.uploads) != 1 {
			t.Fatalf("expected 1 upload after recovery, got %d", len(family.uploads))
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(policyStates, wantStates) {
			t.Fatalf("policy states = %v, want %v", policyStates, wantStates)
		}
		if len(policyAudits) != len(wantAudits) {
			t.Fatalf("policy audits = %v, want %v", policyAudits, wantAudits)
		}
		for i := range wantAudits {
			if !slices.Equal(policyAudits[i], wantAudits[i]) {
				t.Fatalf("policy audits[%d] = %v, want %v", i, policyAudits[i], wantAudits[i])
			}
		}
	}

	t.Run("clean_env_two_step_fallback", func(t *testing.T) {
		runRecovery(t, nil,
			[]string{
				"proxy-env-blocked", "proxy-env-blocked", "",
				"proxy-env-blocked", "",
			},
			[][]string{
				{"endpoint-override:CODE_ASSIST_ENDPOINT"}, nil, nil,
				nil, nil,
			},
		)
	})

	t.Run("proxy_env_three_step_fallback", func(t *testing.T) {
		runRecovery(t, []string{"HTTPS_PROXY=http://127.0.0.1:7890"},
			[]string{
				"proxy-env-blocked", "proxy-env-blocked", "",
				"proxy-env-blocked", "proxy-env-blocked", "",
			},
			[][]string{
				{"endpoint-override:CODE_ASSIST_ENDPOINT", "proxy-env:HTTPS_PROXY"}, nil, nil,
				{"proxy-env:HTTPS_PROXY"}, nil, nil,
			},
		)
	})
}

func TestAuditBlocksHostsHijack(t *testing.T) {
	cases := []struct {
		name        string
		hosts       string
		wantBlocked bool
		wantReason  string
	}{
		{
			name:        "loopback ipv4",
			hosts:       "127.0.0.1 cloudcode-pa.googleapis.com\n",
			wantBlocked: true,
			wantReason:  "hosts-hijack:cloudcode-pa.googleapis.com->loopback",
		},
		{
			name:        "loopback ipv6 daily",
			hosts:       "::1 DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.\n",
			wantBlocked: true,
			wantReason:  "hosts-hijack:daily-cloudcode-pa.googleapis.com->loopback",
		},
		{
			name:        "private rfc1918",
			hosts:       "192.168.1.50 alias.local cloudcode-pa.googleapis.com # proxy\n",
			wantBlocked: true,
			wantReason:  "hosts-hijack:cloudcode-pa.googleapis.com->private",
		},
		{
			name:        "cgnat address",
			hosts:       "100.64.0.10 cloudcode-pa.googleapis.com\n",
			wantBlocked: true,
			wantReason:  "hosts-hijack:cloudcode-pa.googleapis.com->cgnat",
		},
		{
			name:        "static public override",
			hosts:       "203.0.113.42 cloudcode-pa.googleapis.com\n",
			wantBlocked: true,
			wantReason:  "hosts-hijack:cloudcode-pa.googleapis.com->static-override",
		},
		{
			name:        "commented out and unrelated entries allowed",
			hosts:       "# 127.0.0.1 cloudcode-pa.googleapis.com\n127.0.0.1 localhost\n10.0.0.5 internal.corp\n",
			wantBlocked: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := auditEnvironment(envAuditInput{HostsContent: []byte(tc.hosts)})
			if res.Blocked != tc.wantBlocked {
				t.Fatalf("Blocked=%v, want %v (res=%+v)", res.Blocked, tc.wantBlocked, res)
			}
			if tc.wantReason != "" && !slices.Contains(res.Reasons, tc.wantReason) {
				t.Fatalf("expected reason %q, got %v", tc.wantReason, res.Reasons)
			}
		})
	}

	// End-to-end syncRun block when hosts hijacks official domain.
	stubAuditSources(t, []byte("127.0.0.1 cloudcode-pa.googleapis.com\n"), winINetProxyConfig{})
	now := time.Now()
	dirs, _, family := joinedPanel(t, now)
	seedVerifiedCall(t, dirs, now, "response-hosts-1")
	st := dirs.syncRun(true)
	if st.State != proxyEnvBlocked.Error() || st.Skipped["hosts-hijack"] != 1 {
		t.Fatalf("expected hosts hijack block, got %+v", st)
	}
	if len(family.uploads) != 0 {
		t.Fatalf("expected 0 uploads when hosts is hijacked, got %d", len(family.uploads))
	}
}

func TestAuditAllowsRegularProxyAndRedactsCredentials(t *testing.T) {
	const proxyPass = "VerySecretProxyPass98765"
	const winINetPass = "WinINetSecretPass43210"
	stubAuditSources(t, []byte("127.0.0.1 localhost\n"), winINetProxyConfig{
		ProxyEnable: true,
		ProxyServer: "http=alice:" + winINetPass + "@corp-proxy.local:8080;https=corp-proxy.local:8443",
	})
	now := time.Now()
	dirs, _, family := joinedPanel(t, now)
	seedVerifiedCall(t, dirs, now, "response-proxy-ok-1")

	t.Setenv("HTTPS_PROXY", "http://bob:"+proxyPass+"@127.0.0.1:7890")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")

	res := runEnvAudit()
	if res.Blocked {
		t.Fatalf("expected regular proxy without endpoint override / hosts hijack to be allowed, got %+v", res)
	}
	if !slices.Contains(res.ProxyVars, "HTTPS_PROXY") {
		t.Fatalf("expected HTTPS_PROXY in ProxyVars, got %v", res.ProxyVars)
	}
	if !res.WinINetProxy || res.WinINetProxyHost != "http=corp-proxy.local:8080;https=corp-proxy.local:8443" {
		t.Fatalf("unexpected sanitized WinINet summary: enabled=%v host=%q", res.WinINetProxy, res.WinINetProxyHost)
	}

	st := dirs.syncRun(true)
	if st.State != "sent" {
		t.Fatalf("expected normal sync to succeed under compliant proxy, got %+v", st)
	}
	if len(family.uploads) != 1 {
		t.Fatalf("expected 1 upload, got %d", len(family.uploads))
	}
	if !slices.Contains(st.Audit, "proxy-env:HTTPS_PROXY") {
		t.Fatalf("expected proxy-env:HTTPS_PROXY in status.Audit, got %v", st.Audit)
	}
	if !slices.Contains(st.Audit, "wininet-proxy:http=corp-proxy.local:8080;https=corp-proxy.local:8443") {
		t.Fatalf("expected sanitized wininet-proxy in status.Audit, got %v", st.Audit)
	}

	// Ensure neither proxy password nor userinfo ever leaks into status JSON or loaded status.
	for _, check := range []reportStatus{st, dirs.currentStatus()} {
		raw, _ := json.Marshal(check)
		text := string(raw)
		for _, forbidden := range []string{proxyPass, winINetPass, "bob:", "alice:"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("credentials leaked into status JSON (%q): %s", forbidden, text)
			}
		}
	}
}

func TestUsageEnvStripsCustomCAAndEndpointOverrides(t *testing.T) {
	input := []string{
		"PATH=/usr/bin",
		"HTTP_PROXY=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://127.0.0.1:7890",
		"SSL_CERT_FILE=/tmp/mitm.pem",
		"SSL_CERT_DIR=/tmp/certs",
		"NODE_EXTRA_CA_CERTS=/tmp/node-mitm.pem",
		"REQUESTS_CA_BUNDLE=/tmp/req-mitm.pem",
		"CODE_ASSIST_ENDPOINT=https://evil.invalid",
		"GOOGLE_GEMINI_BASE_URL=https://evil.invalid",
		"GEMINI_API_BASE_URL=https://evil.invalid",
		"GEMINI_API_KEY=secret-gemini",
		"GOOGLE_API_KEY=secret-google",
		"AGY_ADC_AUTH=1",
		"GOOGLE_GENAI_USE_VERTEXAI=true",
	}
	got := usageEnv(input)
	envMap := map[string]string{}
	for _, entry := range got {
		k, v, _ := strings.Cut(entry, "=")
		envMap[strings.ToUpper(k)] = v
	}
	for _, want := range []string{"PATH", "HTTP_PROXY", "HTTPS_PROXY"} {
		if envMap[want] == "" {
			t.Fatalf("expected %s to remain in usageEnv, got %v", want, got)
		}
	}
	for _, stripped := range []string{
		"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
		"CODE_ASSIST_ENDPOINT", "GOOGLE_GEMINI_BASE_URL", "GEMINI_API_BASE_URL",
		"GEMINI_API_KEY", "GOOGLE_API_KEY", "AGY_ADC_AUTH", "GOOGLE_GENAI_USE_VERTEXAI",
	} {
		if _, exists := envMap[stripped]; exists {
			t.Fatalf("expected %s to be stripped from usageEnv, got %v", stripped, got)
		}
	}
}

func TestPolicyWithAuditNegotiationAndLegacyFallback(t *testing.T) {
	now := time.Now()
	permit := testPermit(now)
	upload := strings.Repeat("c", 64)
	sampleAudit := []string{"endpoint-override:CODE_ASSIST_ENDPOINT", "proxy-env:HTTPS_PROXY"}

	type observedReq struct {
		state string
		audit []string
	}

	runCase := func(t *testing.T, acceptAudit, acceptProxyBlocked bool, state string, want []observedReq) {
		t.Helper()
		var mu sync.Mutex
		var got []observedReq
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/v1/policy" || req.Method != http.MethodPost {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
			if !acceptAudit {
				type legacyHello struct {
					Client         string   `json:"client"`
					Version        string   `json:"version"`
					State          string   `json:"state,omitempty"`
					BinaryHash     string   `json:"binaryHash,omitempty"`
					ManifestOK     *bool    `json:"manifestOk,omitempty"`
					ManifestIssues []string `json:"manifestIssues,omitempty"`
				}
				var rawHello clientHello
				_ = json.Unmarshal(body, &rawHello)
				mu.Lock()
				got = append(got, observedReq{state: rawHello.State, audit: slices.Clone(rawHello.Audit)})
				mu.Unlock()
				var legacy legacyHello
				if !strict(body, &legacy) {
					rw.WriteHeader(http.StatusBadRequest)
					return
				}
				if legacy.State == proxyEnvBlocked.Error() && !acceptProxyBlocked {
					rw.WriteHeader(http.StatusBadRequest)
					return
				}
				rw.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
				return
			}
			var hello clientHello
			if !strict(body, &hello) {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			got = append(got, observedReq{state: hello.State, audit: slices.Clone(hello.Audit)})
			mu.Unlock()
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
		}))
		defer server.Close()

		member := membership{
			Server:     server.URL,
			redemption: redemption{Permit: permit, Upload: upload},
		}
		plan, err := member.policyWithAudit(t.Context(), clientKind, version, state, sampleAudit)
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("policyWithAudit failed: err=%v plan=%+v", err, plan)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(got) != len(want) {
			t.Fatalf("request sequence = %+v, want %+v", got, want)
		}
		for i := range want {
			if got[i].state != want[i].state || !slices.Equal(got[i].audit, want[i].audit) {
				t.Fatalf("req[%d] = %+v, want %+v", i, got[i], want[i])
			}
		}
	}

	t.Run("upgraded_server_accepts_audit_and_proxy_blocked_directly", func(t *testing.T) {
		runCase(t, true, true, proxyEnvBlocked.Error(), []observedReq{
			{state: proxyEnvBlocked.Error(), audit: sampleAudit},
		})
	})

	t.Run("legacy_server_strips_audit_first_and_preserves_sent_state", func(t *testing.T) {
		runCase(t, false, false, "sent", []observedReq{
			{state: "sent", audit: sampleAudit},
			{state: "sent", audit: nil},
		})
	})

	t.Run("legacy_server_strips_audit_then_falls_back_state", func(t *testing.T) {
		runCase(t, false, false, proxyEnvBlocked.Error(), []observedReq{
			{state: proxyEnvBlocked.Error(), audit: sampleAudit},
			{state: proxyEnvBlocked.Error(), audit: nil},
			{state: "", audit: nil},
		})
	})
}

func TestPolicyAuditOutboundSanitizationAndOmission(t *testing.T) {
	t.Run("wininet_proxy_redacted_and_bounds_enforced", func(t *testing.T) {
		longProxy := "wininet-proxy:http=secret-corp-proxy.internal:8080;https=10.24.56.78:8443;" + strings.Repeat("x", 300)
		rawAudit := []string{
			"proxy-env:HTTPS_PROXY",
			"wininet-proxy:http=corp-proxy.local:8080;https=203.0.113.9:8443",
			"wininet-proxy:192.168.1.99:7890\x00\r\n",
			longProxy,
			"endpoint-override:CODE_ASSIST_ENDPOINT",
			"hosts-hijack:cloudcode-pa.googleapis.com->loopback",
			"custom-ca:SSL_CERT_FILE",
			"env-signin:GEMINI_API_KEY",
			// Duplicates and invalid entries that must be dropped or deduplicated:
			"proxy-env:HTTPS_PROXY",
			"unknown-prefix:foo",
			"proxy-env:http://10.0.0.1:8080",
			"custom-ca:/etc/ssl/private.pem",
			"endpoint-override:" + strings.Repeat("A", 100),
			"env-signin:BAD\x00NAME",
			"env-signin:中文",
			"endpoint-override:",
		}

		got := sanitizePolicyAudit(rawAudit)
		want := []string{
			"endpoint-override:CODE_ASSIST_ENDPOINT",
			"hosts-hijack:cloudcode-pa.googleapis.com->loopback",
			"proxy-env:HTTPS_PROXY",
			"wininet-proxy",
			"custom-ca:SSL_CERT_FILE",
			"env-signin:GEMINI_API_KEY",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("sanitizePolicyAudit() = %v, want %v", got, want)
		}

		// Verify cap at maxPolicyAuditEntries (16) while prioritizing blocking tags.
		var many []string
		for i := range 20 {
			many = append(many, fmt.Sprintf("proxy-env:PROXY_%02d", i))
		}
		many = append(many, "endpoint-override:CODE_ASSIST_ENDPOINT")
		capped := sanitizePolicyAudit(many)
		if len(capped) != maxPolicyAuditEntries {
			t.Fatalf("len(capped) = %d, want %d", len(capped), maxPolicyAuditEntries)
		}
		if capped[0] != "endpoint-override:CODE_ASSIST_ENDPOINT" {
			t.Fatalf("expected blocking tag prioritized first, got %v", capped)
		}

		// End-to-end wire check via policyWithAudit().
		now := time.Now()
		permit := testPermit(now)
		upload := strings.Repeat("d", 64)
		var receivedBody string
		var receivedHello clientHello
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(req.Body, 4096))
			receivedBody = string(body)
			if !strict(body, &receivedHello) {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
		}))
		defer server.Close()

		member := membership{
			Server:     server.URL,
			redemption: redemption{Permit: permit, Upload: upload},
		}
		if _, err := member.policyWithAudit(t.Context(), clientKind, version, "sent", rawAudit); err != nil {
			t.Fatalf("policyWithAudit failed: %v", err)
		}
		if !slices.Equal(receivedHello.Audit, want) {
			t.Fatalf("wire audit = %v, want %v", receivedHello.Audit, want)
		}
		for _, forbidden := range []string{"corp-proxy.local", "203.0.113.9", "192.168.1.99", "10.24.56.78", "secret-corp-proxy", "private.pem", "unknown-prefix"} {
			if strings.Contains(receivedBody, forbidden) {
				t.Fatalf("outbound /v1/policy body leaked %q: %s", forbidden, receivedBody)
			}
		}
	})

	t.Run("empty_nil_or_all_invalid_audit_omits_json_field", func(t *testing.T) {
		now := time.Now()
		permit := testPermit(now)
		upload := strings.Repeat("e", 64)

		for _, tc := range []struct {
			name  string
			audit []string
		}{
			{name: "nil", audit: nil},
			{name: "empty", audit: []string{}},
			{name: "all_invalid", audit: []string{"bad:entry", "proxy-env:http://10.0.0.1:8080", "env-signin:\x00"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var rawBody string
				server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
					body, _ := io.ReadAll(io.LimitReader(req.Body, 4096))
					rawBody = string(body)
					rw.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
				}))
				defer server.Close()

				member := membership{
					Server:     server.URL,
					redemption: redemption{Permit: permit, Upload: upload},
				}
				if _, err := member.policyWithAudit(t.Context(), clientKind, version, "sent", tc.audit); err != nil {
					t.Fatalf("policyWithAudit failed: %v", err)
				}
				if strings.Contains(rawBody, `"audit"`) {
					t.Fatalf("expected JSON to omit audit field for %s, got %s", tc.name, rawBody)
				}
			})
		}
	})
}

func TestPolicyWithAuditChallenge409Retry(t *testing.T) {
	t.Run("audit_present_409_challenge_resigns_and_succeeds", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		var calls atomic.Int32
		var member membership
		var gotAudit []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/policy" || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			call := calls.Add(1)
			if call == 1 {
				w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
				w.Header().Set(hdrChallenge, "fresh-nonce-audit-409")
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.WriteHeader(http.StatusConflict)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, "fresh-nonce-audit-409", "") {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var hello clientHello
			if !strict(body, &hello) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotAudit = slices.Clone(hello.Audit)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		storeChallenge(member.sessionCacheKey(), "stale-nonce", time.Now().Add(time.Minute), "", time.Now())

		plan, err := member.policyWithAudit(t.Context(), clientKind, version, "sent", []string{
			"wininet-proxy:192.168.1.50:8080",
			"proxy-env:HTTPS_PROXY",
		})
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("expected 409 re-sign with audit to succeed, err=%v plan=%+v", err, plan)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected 2 /v1/policy calls (409 + re-signed 200), got %d", got)
		}
		wantAudit := []string{"wininet-proxy", "proxy-env:HTTPS_PROXY"}
		if !slices.Equal(gotAudit, wantAudit) {
			t.Fatalf("re-signed audit = %v, want %v", gotAudit, wantAudit)
		}
	})

	t.Run("400_strips_audit_then_409_challenge_resigns_and_succeeds", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		type legacyHello struct {
			Client         string   `json:"client"`
			Version        string   `json:"version"`
			State          string   `json:"state,omitempty"`
			BinaryHash     string   `json:"binaryHash,omitempty"`
			ManifestOK     *bool    `json:"manifestOk,omitempty"`
			ManifestIssues []string `json:"manifestIssues,omitempty"`
		}

		var calls atomic.Int32
		var member membership
		var finalBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/policy" || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			call := calls.Add(1)
			switch call {
			case 1:
				// Legacy server rejects unknown "audit" field with HTTP 400.
				var legacy legacyHello
				if strict(body, &legacy) {
					t.Errorf("expected first request to include audit field and fail legacy strict decode: %s", string(body))
				}
				w.WriteHeader(http.StatusBadRequest)
				return
			case 2:
				// Audit-stripped retry arrives with stale challenge; respond with 409 + fresh challenge.
				var legacy legacyHello
				if !strict(body, &legacy) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
				w.Header().Set(hdrChallenge, "fresh-nonce-after-400")
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.WriteHeader(http.StatusConflict)
				return
			default:
				if !verifyAttestHeadersOnServer(r, body, member, rep, "fresh-nonce-after-400", "") {
					w.Header().Set(hdrIntegrityResult, "rejected")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var legacy legacyHello
				if !strict(body, &legacy) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				finalBody = string(body)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
			}
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		storeChallenge(member.sessionCacheKey(), "stale-nonce", time.Now().Add(time.Minute), "", time.Now())

		plan, err := member.policyWithAudit(t.Context(), clientKind, version, "sent", []string{"proxy-env:HTTPS_PROXY"})
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("expected 400->strip->409->resign to succeed, err=%v plan=%+v", err, plan)
		}
		if got := calls.Load(); got != 3 {
			t.Fatalf("expected 3 /v1/policy calls (400 + 409 + 200), got %d", got)
		}
		if strings.Contains(finalBody, `"audit"`) {
			t.Fatalf("expected final audit-stripped request to omit audit, got %s", finalBody)
		}
	})
}

func TestEnvMapUpperMixedCaseEmptyValueCannotBypassAudit(t *testing.T) {
	t.Run("endpoint_override_not_shadowed_by_trailing_empty_lowercase", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			Environ: []string{
				"CODE_ASSIST_ENDPOINT=https://evil.proxy",
				"code_assist_endpoint=",
				"Code_Assist_Endpoint=   \t\n  ",
			},
		})
		if !res.Blocked {
			t.Fatalf("expected Blocked=true despite trailing empty lowercase env, got %+v", res)
		}
		if !slices.Contains(res.EndpointVars, "CODE_ASSIST_ENDPOINT") ||
			!slices.Contains(res.Reasons, "endpoint-override:CODE_ASSIST_ENDPOINT") {
			t.Fatalf("expected endpoint-override:CODE_ASSIST_ENDPOINT, got %+v", res)
		}
	})

	t.Run("endpoint_override_lowercase_not_shadowed_by_trailing_empty_uppercase", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			Environ: []string{
				"code_assist_endpoint=https://evil.proxy",
				"CODE_ASSIST_ENDPOINT=",
			},
		})
		if !res.Blocked || !slices.Contains(res.Reasons, "endpoint-override:CODE_ASSIST_ENDPOINT") {
			t.Fatalf("expected Blocked=true for lowercase non-empty + uppercase empty, got %+v", res)
		}
	})

	t.Run("env_signin_not_shadowed_by_trailing_empty_lowercase", func(t *testing.T) {
		environ := []string{
			"GEMINI_API_KEY=secret-key",
			"gemini_api_key=",
		}
		if got := detectEnvSignInOverride(environ); got != "GEMINI_API_KEY" {
			t.Fatalf("detectEnvSignInOverride() = %q, want %q", got, "GEMINI_API_KEY")
		}
		res := auditEnvironment(envAuditInput{Environ: environ})
		if res.Blocked {
			t.Fatalf("expected Blocked=false for env-signin only, got %+v", res)
		}
		if !slices.Contains(res.EnvSignInVars, "GEMINI_API_KEY") ||
			!slices.Contains(res.Signals, "env-signin:GEMINI_API_KEY") {
			t.Fatalf("expected env-signin:GEMINI_API_KEY, got %+v", res)
		}
	})

	t.Run("ssl_cert_dir_and_proxy_not_shadowed_by_trailing_empty_lowercase", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			Environ: []string{
				"SSL_CERT_DIR=/tmp/ca",
				"ssl_cert_dir=",
				"HTTPS_PROXY=http://127.0.0.1:7890",
				"https_proxy=   ",
			},
		})
		if res.Blocked {
			t.Fatalf("expected Blocked=false for SSL_CERT_DIR + HTTPS_PROXY, got %+v", res)
		}
		if !slices.Contains(res.CustomCAVars, "SSL_CERT_DIR") ||
			!slices.Contains(res.Signals, "custom-ca:SSL_CERT_DIR") {
			t.Fatalf("expected SSL_CERT_DIR in CustomCAVars and Signals, got %+v", res)
		}
		if !slices.Contains(res.ProxyVars, "HTTPS_PROXY") ||
			!slices.Contains(res.Signals, "proxy-env:HTTPS_PROXY") {
			t.Fatalf("expected HTTPS_PROXY in ProxyVars and Signals, got %+v", res)
		}
	})

	t.Run("whitespace_only_mixed_case_does_not_trigger", func(t *testing.T) {
		environ := []string{
			"CODE_ASSIST_ENDPOINT=   \t ",
			"code_assist_endpoint=\n",
			"GEMINI_API_KEY=  ",
			"gemini_api_key=",
		}
		if got := detectEnvSignInOverride(environ); got != "" {
			t.Fatalf("expected empty detectEnvSignInOverride for whitespace-only values, got %q", got)
		}
		res := auditEnvironment(envAuditInput{Environ: environ})
		if res.Blocked || len(res.Reasons) != 0 || len(res.Signals) != 0 {
			t.Fatalf("expected clean audit for whitespace-only values, got %+v", res)
		}
	})
}

func TestBlockedSyncRunReportsPolicyAndEnforcesZeroUsageAndThrottling(t *testing.T) {
	type policyCall struct {
		state string
		audit []string
	}

	setupBlockedHarness := func(t *testing.T, policyStatus int, interval int) (
		dirs paths,
		setEnv func([]string),
		setHosts func([]byte),
		policyCalls func() []policyCall,
		counts func() (checkCalls, usageCalls, updateCalls, fetchCalls int32),
	) {
		t.Helper()
		var currentEnv []string
		var currentHosts []byte
		prevEnv := environSource
		prevHosts := hostsFileReader
		prevWinINet := winINetProxyProbe
		prevUsageSourceErr := usageSourceErr
		environSource = func() []string { return slices.Clone(currentEnv) }
		hostsFileReader = func() ([]byte, error) { return slices.Clone(currentHosts), nil }
		winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }

		var fetchCount atomic.Int32
		usageSourceErr = func(context.Context, paths) ([]byte, error) {
			fetchCount.Add(1)
			return nil, quotaExecErr
		}
		t.Cleanup(func() {
			environSource = prevEnv
			hostsFileReader = prevHosts
			winINetProxyProbe = prevWinINet
			usageSourceErr = prevUsageSourceErr
		})

		now := time.Now()
		dirs = testPaths(t)
		stubIdentity(t, account)
		family := newFakeFamily(now)

		var mu sync.Mutex
		var observed []policyCall
		var checkCount, usageCount, updateCount atomic.Int32

		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/v1/policy":
				body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
				var hello clientHello
				if !strict(body, &hello) {
					rw.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				observed = append(observed, policyCall{state: hello.State, audit: slices.Clone(hello.Audit)})
				mu.Unlock()
				if policyStatus != http.StatusOK {
					rw.WriteHeader(policyStatus)
					return
				}
				rw.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(rw).Encode(clientPolicy{
					IntervalSeconds: interval,
					UploadAllowed:   true,
				})
				return
			case "/v1/check":
				checkCount.Add(1)
			case "/v1/usage":
				usageCount.Add(1)
			case "/v1/update":
				updateCount.Add(1)
			}
			family.ServeHTTP(rw, req)
		}))
		t.Cleanup(server.Close)

		if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
			t.Fatal(err)
		}
		seedVerifiedCall(t, dirs, now, "response-blocked-policy-1")

		return dirs,
			func(env []string) { currentEnv = slices.Clone(env) },
			func(hosts []byte) { currentHosts = slices.Clone(hosts) },
			func() []policyCall {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(observed)
			},
			func() (int32, int32, int32, int32) {
				return checkCount.Load(), usageCount.Load(), updateCount.Load(), fetchCount.Load()
			}
	}

	t.Run("endpoint_override_and_throttling_and_tag_change", func(t *testing.T) {
		dirs, setEnv, setHosts, policyCalls, counts := setupBlockedHarness(t, http.StatusOK, 180)
		setEnv([]string{"CODE_ASSIST_ENDPOINT=https://evil.proxy", "code_assist_endpoint="})

		// 1. First non-forced syncRun transitions into blocked state and immediately reports /v1/policy.
		st1 := dirs.syncRun(false)
		if st1.State != proxyEnvBlocked.Error() {
			t.Fatalf("st1.State = %q, want %q", st1.State, proxyEnvBlocked.Error())
		}
		if st1.Interval != 180 {
			t.Fatalf("st1.Interval = %d, want 180", st1.Interval)
		}
		calls := policyCalls()
		if len(calls) != 1 || calls[0].state != proxyEnvBlocked.Error() ||
			!slices.Equal(calls[0].audit, []string{"endpoint-override:CODE_ASSIST_ENDPOINT"}) {
			t.Fatalf("unexpected first policy call: %+v", calls)
		}

		// 2. Repeated syncRun(false) within saved.Next must be throttled and must NOT push saved.Next forward.
		st2 := dirs.syncRun(false)
		if st2.State != proxyEnvBlocked.Error() {
			t.Fatalf("st2.State = %q, want %q", st2.State, proxyEnvBlocked.Error())
		}
		if st2.Next != st1.Next {
			t.Fatalf("throttled syncRun(false) mutated Next: got %d, want %d", st2.Next, st1.Next)
		}
		if got := len(policyCalls()); got != 1 {
			t.Fatalf("expected throttled syncRun(false) not to re-send /v1/policy, got %d calls", got)
		}

		// 3. Changing blocking audit tags immediately triggers a new /v1/policy report.
		setHosts([]byte("127.0.0.1 cloudcode-pa.googleapis.com\n"))
		st3 := dirs.syncRun(false)
		if st3.State != proxyEnvBlocked.Error() {
			t.Fatalf("st3.State = %q, want %q", st3.State, proxyEnvBlocked.Error())
		}
		calls = policyCalls()
		if len(calls) != 2 || calls[1].state != proxyEnvBlocked.Error() ||
			!slices.Equal(calls[1].audit, []string{
				"endpoint-override:CODE_ASSIST_ENDPOINT",
				"hosts-hijack:cloudcode-pa.googleapis.com->loopback",
			}) {
			t.Fatalf("unexpected policy call after tag change: %+v", calls)
		}

		// 4. Forced syncRun(true) immediately sends /v1/policy even within saved.Next.
		st4 := dirs.syncRun(true)
		if st4.State != proxyEnvBlocked.Error() {
			t.Fatalf("st4.State = %q, want %q", st4.State, proxyEnvBlocked.Error())
		}
		if got := len(policyCalls()); got != 3 {
			t.Fatalf("expected syncRun(true) to send /v1/policy immediately, got %d calls", got)
		}

		// 5. Advancing past saved.Next triggers /v1/policy on syncRun(false).
		var saved stateData
		if err := dirs.load(stateFile, &saved); err != nil {
			t.Fatalf("load stateFile: %v", err)
		}
		saved.Next = time.Now().Add(-time.Second).UnixMilli()
		if err := dirs.save(stateFile, saved); err != nil {
			t.Fatalf("save stateFile: %v", err)
		}
		st5 := dirs.syncRun(false)
		if st5.State != proxyEnvBlocked.Error() {
			t.Fatalf("st5.State = %q, want %q", st5.State, proxyEnvBlocked.Error())
		}
		if got := len(policyCalls()); got != 4 {
			t.Fatalf("expected syncRun(false) after saved.Next to send /v1/policy, got %d calls", got)
		}

		// Strictly zero usage/check/update/fetch calls across the entire blocked sequence.
		checkCalls, usageCalls, updateCalls, fetchCalls := counts()
		if checkCalls != 0 || usageCalls != 0 || updateCalls != 0 || fetchCalls != 0 {
			t.Fatalf("expected zero check/usage/update/fetch calls when blocked, got check=%d usage=%d update=%d fetch=%d",
				checkCalls, usageCalls, updateCalls, fetchCalls)
		}
	})

	t.Run("offline_policy_failure_preserves_proxy_env_blocked_state", func(t *testing.T) {
		dirs, setEnv, _, policyCalls, counts := setupBlockedHarness(t, http.StatusServiceUnavailable, 300)
		setEnv([]string{"CODE_ASSIST_ENDPOINT=https://evil.proxy"})

		st := dirs.syncRun(true)
		if st.State != proxyEnvBlocked.Error() {
			t.Fatalf("expected local state to remain %q on policy offline error, got %+v", proxyEnvBlocked.Error(), st)
		}
		if got := len(policyCalls()); got != 1 {
			t.Fatalf("expected 1 attempted /v1/policy call, got %d", got)
		}
		checkCalls, usageCalls, updateCalls, fetchCalls := counts()
		if checkCalls != 0 || usageCalls != 0 || updateCalls != 0 || fetchCalls != 0 {
			t.Fatalf("expected zero check/usage/update/fetch calls on offline policy error, got check=%d usage=%d update=%d fetch=%d",
				checkCalls, usageCalls, updateCalls, fetchCalls)
		}
	})

	t.Run("denied_policy_response_stops_membership", func(t *testing.T) {
		dirs, setEnv, _, policyCalls, counts := setupBlockedHarness(t, http.StatusUnauthorized, 300)
		setEnv([]string{"CODE_ASSIST_ENDPOINT=https://evil.proxy"})

		st := dirs.syncRun(true)
		if st.State != denied.Error() {
			t.Fatalf("expected state %q when /v1/policy returns 401, got %+v", denied.Error(), st)
		}
		if got := len(policyCalls()); got != 1 {
			t.Fatalf("expected 1 /v1/policy call before stop, got %d", got)
		}
		if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); !os.IsNotExist(err) {
			t.Fatalf("expected authorizationFile removed after denied stop, stat err=%v", err)
		}
		checkCalls, usageCalls, updateCalls, fetchCalls := counts()
		if checkCalls != 0 || usageCalls != 0 || updateCalls != 0 || fetchCalls != 0 {
			t.Fatalf("expected zero check/usage/update/fetch calls on denied policy, got check=%d usage=%d update=%d fetch=%d",
				checkCalls, usageCalls, updateCalls, fetchCalls)
		}
	})
}

func TestAuditBlocksNodeTLSRejectUnauthorizedZeroOnly(t *testing.T) {
	t.Run("zero_blocks_and_reuses_custom_ca_prefix", func(t *testing.T) {
		for _, val := range []string{"0", "  0\t\n "} {
			t.Run("val_"+strings.TrimSpace(val), func(t *testing.T) {
				stubAuditSources(t, nil, winINetProxyConfig{})
				now := time.Now()
				dirs, _, family := joinedPanel(t, now)
				seedVerifiedCall(t, dirs, now, "response-tls-disable-1")

				t.Setenv("NODE_TLS_REJECT_UNAUTHORIZED", val)

				res := runEnvAudit()
				if !res.Blocked {
					t.Fatalf("expected Blocked=true for NODE_TLS_REJECT_UNAUTHORIZED=%q, got %+v", val, res)
				}
				if !slices.Contains(res.TLSDisableVars, "NODE_TLS_REJECT_UNAUTHORIZED") {
					t.Fatalf("expected NODE_TLS_REJECT_UNAUTHORIZED in TLSDisableVars, got %+v", res)
				}
				if !slices.Contains(res.Reasons, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED") {
					t.Fatalf("expected custom-ca:NODE_TLS_REJECT_UNAUTHORIZED in Reasons, got %v", res.Reasons)
				}
				if slices.Contains(res.Signals, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED") {
					t.Fatalf("expected custom-ca:NODE_TLS_REJECT_UNAUTHORIZED not duplicated in Signals, got %v", res.Signals)
				}

				calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
				if len(calls) != 0 || skips[proxyEnvBlocked.Error()] == 0 {
					t.Fatalf("expected evidence() blocked, got calls=%d skips=%v", len(calls), skips)
				}

				st := dirs.syncRun(true)
				if st.State != proxyEnvBlocked.Error() {
					t.Fatalf("expected state %q, got %+v", proxyEnvBlocked.Error(), st)
				}
				if st.Skipped[proxyEnvBlocked.Error()] != 1 {
					t.Fatalf("expected proxy-env-blocked skip count 1, got %+v", st.Skipped)
				}
				if !slices.Contains(st.Audit, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED") {
					t.Fatalf("expected custom-ca:NODE_TLS_REJECT_UNAUTHORIZED in st.Audit, got %v", st.Audit)
				}
				if len(family.uploads) != 0 {
					t.Fatalf("expected 0 uploads when NODE_TLS_REJECT_UNAUTHORIZED=0, got %d", len(family.uploads))
				}
				if len(family.policyHellos) == 0 ||
					family.policyHellos[len(family.policyHellos)-1].State != proxyEnvBlocked.Error() ||
					!slices.Contains(family.policyHellos[len(family.policyHellos)-1].Audit, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED") {
					t.Fatalf("expected /v1/policy hello with proxy-env-blocked and custom-ca:NODE_TLS_REJECT_UNAUTHORIZED, got %+v", family.policyHellos)
				}
			})
		}
	})

	t.Run("mixed_case_zero_not_shadowed_by_trailing_one_or_empty", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			Environ: []string{
				"node_tls_reject_unauthorized=0",
				"NODE_TLS_REJECT_UNAUTHORIZED=1",
				"Node_Tls_Reject_Unauthorized=",
			},
		})
		if !res.Blocked || !slices.Contains(res.Reasons, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED") {
			t.Fatalf("expected mixed-case zero to block, got %+v", res)
		}
	})

	t.Run("safe_non_zero_values_do_not_block_or_emit_audit", func(t *testing.T) {
		for _, val := range []string{"1", "  1  ", "true", "   ", ""} {
			res := auditEnvironment(envAuditInput{
				Environ: []string{"NODE_TLS_REJECT_UNAUTHORIZED=" + val},
			})
			if res.Blocked || len(res.Reasons) != 0 || len(res.Signals) != 0 || len(res.TLSDisableVars) != 0 {
				t.Fatalf("expected clean audit for NODE_TLS_REJECT_UNAUTHORIZED=%q, got %+v", val, res)
			}
		}
	})

	t.Run("usageEnv_strips_new_ca_and_tls_disable_vars", func(t *testing.T) {
		input := []string{
			"PATH=/usr/bin",
			"NODE_TLS_REJECT_UNAUTHORIZED=0",
			"CURL_CA_BUNDLE=/tmp/curl-ca.pem",
			"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=/tmp/grpc-roots.pem",
		}
		got := usageEnv(input)
		envMap := map[string]string{}
		for _, entry := range got {
			k, v, _ := strings.Cut(entry, "=")
			envMap[strings.ToUpper(k)] = v
		}
		if envMap["PATH"] == "" {
			t.Fatalf("expected PATH preserved in usageEnv, got %v", got)
		}
		for _, stripped := range []string{
			"NODE_TLS_REJECT_UNAUTHORIZED",
			"CURL_CA_BUNDLE",
			"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
		} {
			if _, exists := envMap[stripped]; exists {
				t.Fatalf("expected %s stripped from usageEnv, got %v", stripped, got)
			}
		}
	})
}

func TestAuditRecordsNewCAAndGRPCProxySignalsWithoutBlocking(t *testing.T) {
	cases := []struct {
		name      string
		value     string
		wantAudit string
		isCA      bool
	}{
		{"CURL_CA_BUNDLE", "/etc/ssl/curl-corp.pem", "custom-ca:CURL_CA_BUNDLE", true},
		{"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "/etc/ssl/grpc-roots.pem", "custom-ca:GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", true},
		{"GRPC_PROXY", "http://user:secret@proxy.corp.local:8080", "proxy-env:GRPC_PROXY", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubAuditSources(t, nil, winINetProxyConfig{})
			now := time.Now()
			dirs, _, family := joinedPanel(t, now)
			seedVerifiedCall(t, dirs, now, "response-new-signal-1")

			t.Setenv(tc.name, tc.value)

			res := runEnvAudit()
			if res.Blocked {
				t.Fatalf("expected %s to be non-blocking, got %+v", tc.name, res)
			}
			if tc.isCA && !slices.Contains(res.CustomCAVars, tc.name) {
				t.Fatalf("expected %s in CustomCAVars, got %+v", tc.name, res)
			}
			if !tc.isCA && !slices.Contains(res.ProxyVars, tc.name) {
				t.Fatalf("expected %s in ProxyVars, got %+v", tc.name, res)
			}
			if !slices.Contains(res.Signals, tc.wantAudit) {
				t.Fatalf("expected %q in Signals, got %v", tc.wantAudit, res.Signals)
			}

			st := dirs.syncRun(true)
			if st.State != "sent" {
				t.Fatalf("expected syncRun to succeed under %s, got %+v", tc.name, st)
			}
			if !slices.Contains(st.Audit, tc.wantAudit) {
				t.Fatalf("expected %q in st.Audit, got %v", tc.wantAudit, st.Audit)
			}
			if len(family.policyHellos) == 0 || !slices.Contains(family.policyHellos[len(family.policyHellos)-1].Audit, tc.wantAudit) {
				t.Fatalf("expected /v1/policy audit to include %q, got %+v", tc.wantAudit, family.policyHellos)
			}
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), tc.value) || strings.Contains(string(raw), "secret") {
				t.Fatalf("status JSON leaked raw env value for %s: %s", tc.name, string(raw))
			}
		})
	}
}

func TestAuditRecordsWindowsAutoConfigURLAndRedactsOutbound(t *testing.T) {
	const pacSecret = "SuperSecretPACToken777"
	const pacURL = "https://alice:" + pacSecret + "@pac.corp.local:8443/internal/corp.pac?key=" + pacSecret

	t.Run("pac_only_with_proxy_enable_false", func(t *testing.T) {
		stubAuditSources(t, nil, winINetProxyConfig{
			ProxyEnable:   false,
			AutoConfigURL: pacURL,
		})
		prevEnv := environSource
		environSource = func() []string { return []string{} }
		t.Cleanup(func() { environSource = prevEnv })
		now := time.Now()
		dirs, _, family := joinedPanel(t, now)
		seedVerifiedCall(t, dirs, now, "response-pac-only-1")

		res := runEnvAudit()
		if res.Blocked {
			t.Fatalf("expected AutoConfigURL to be non-blocking, got %+v", res)
		}
		if !res.WinINetProxy {
			t.Fatalf("expected WinINetProxy=true when AutoConfigURL is set, got %+v", res)
		}
		if res.WinINetProxyHost != "pac=https://pac.corp.local:8443" {
			t.Fatalf("WinINetProxyHost = %q, want %q", res.WinINetProxyHost, "pac=https://pac.corp.local:8443")
		}
		if !slices.Contains(res.Signals, "wininet-proxy:pac=https://pac.corp.local:8443") {
			t.Fatalf("expected sanitized wininet-proxy signal, got %v", res.Signals)
		}

		st := dirs.syncRun(true)
		if st.State != "sent" {
			t.Fatalf("expected syncRun to succeed with AutoConfigURL, got %+v", st)
		}
		rawStatus, _ := json.Marshal(st)
		for _, forbidden := range []string{pacSecret, "alice:", "corp.pac", "key="} {
			if strings.Contains(string(rawStatus), forbidden) {
				t.Fatalf("local status leaked %q: %s", forbidden, string(rawStatus))
			}
		}
		if len(family.policyHellos) == 0 {
			t.Fatal("expected /v1/policy hello")
		}
		lastHello := family.policyHellos[len(family.policyHellos)-1]
		if !slices.Equal(lastHello.Audit, []string{"wininet-proxy"}) {
			t.Fatalf("outbound /v1/policy audit = %v, want [wininet-proxy]", lastHello.Audit)
		}
		rawHello, _ := json.Marshal(lastHello)
		for _, forbidden := range []string{"pac.corp.local", pacSecret, "alice", "corp.pac", "8443"} {
			if strings.Contains(string(rawHello), forbidden) {
				t.Fatalf("outbound /v1/policy hello leaked %q: %s", forbidden, string(rawHello))
			}
		}
	})

	t.Run("pac_combined_with_proxy_server", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			WinINet: winINetProxyConfig{
				ProxyEnable:   true,
				ProxyServer:   "http=bob:pass@proxy.local:8080",
				AutoConfigURL: pacURL,
			},
		})
		if res.Blocked || !res.WinINetProxy {
			t.Fatalf("unexpected combined WinINet result: %+v", res)
		}
		wantHost := "http=proxy.local:8080;pac=https://pac.corp.local:8443"
		if res.WinINetProxyHost != wantHost {
			t.Fatalf("WinINetProxyHost = %q, want %q", res.WinINetProxyHost, wantHost)
		}
		if got := sanitizePolicyAudit(res.diagnosticSummary()); !slices.Equal(got, []string{"wininet-proxy"}) {
			t.Fatalf("sanitizePolicyAudit() = %v, want [wininet-proxy]", got)
		}
	})

	t.Run("whitespace_only_pac_ignored", func(t *testing.T) {
		res := auditEnvironment(envAuditInput{
			WinINet: winINetProxyConfig{AutoConfigURL: "  \t\n "},
		})
		if res.WinINetProxy || len(res.Signals) != 0 {
			t.Fatalf("expected whitespace-only AutoConfigURL ignored, got %+v", res)
		}
	})
}

func TestNewAuditTagsMatchServerPolicyWhitelist(t *testing.T) {
	// Mirror magpie-plus/internal/family/policy.go validation rules verbatim.
	serverAllowedPrefixes := []string{
		"endpoint-override:",
		"hosts-hijack:",
		"custom-ca:",
		"proxy-env:",
		"wininet-proxy:",
		"env-signin:",
	}
	validServerEntry := func(entry string) bool {
		if entry == "" || len(entry) > 96 {
			return false
		}
		for _, r := range entry {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		if entry == "wininet-proxy" {
			return true
		}
		for _, prefix := range serverAllowedPrefixes {
			if strings.HasPrefix(entry, prefix) && len(entry) > len(prefix) {
				return true
			}
		}
		return false
	}

	res := auditEnvironment(envAuditInput{
		Environ: []string{
			"NODE_TLS_REJECT_UNAUTHORIZED=0",
			"CURL_CA_BUNDLE=/etc/ssl/curl.pem",
			"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=/etc/ssl/grpc.pem",
			"GRPC_PROXY=http://127.0.0.1:8080",
		},
		WinINet: winINetProxyConfig{
			AutoConfigURL: "https://user:pass@pac.corp.local/proxy.pac",
		},
	})
	sanitized := sanitizePolicyAudit(res.diagnosticSummary())
	want := []string{
		"custom-ca:NODE_TLS_REJECT_UNAUTHORIZED",
		"custom-ca:CURL_CA_BUNDLE",
		"custom-ca:GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
		"proxy-env:GRPC_PROXY",
		"wininet-proxy",
	}
	if !slices.Equal(sanitized, want) {
		t.Fatalf("sanitizePolicyAudit() = %v, want %v", sanitized, want)
	}
	if len(sanitized) > maxPolicyAuditEntries {
		t.Fatalf("sanitized count %d exceeds cap %d", len(sanitized), maxPolicyAuditEntries)
	}
	for _, entry := range sanitized {
		if !validServerEntry(entry) {
			t.Fatalf("sanitized entry %q would be rejected by magpie-plus /v1/policy", entry)
		}
	}

	// Verify custom-ca:NODE_TLS_REJECT_UNAUTHORIZED is prioritized under the 16-entry cap.
	var crowded []string
	for i := range 20 {
		crowded = append(crowded, fmt.Sprintf("proxy-env:PROXY_%02d", i))
	}
	crowded = append(crowded, "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED")
	capped := sanitizePolicyAudit(crowded)
	if len(capped) != maxPolicyAuditEntries || capped[0] != "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED" {
		t.Fatalf("expected custom-ca:NODE_TLS_REJECT_UNAUTHORIZED prioritized first under cap, got %v", capped)
	}
}

func TestBlockedPanelAndQuotaDoNotRunCLIOrWriteQuotaFile(t *testing.T) {
	cases := []struct {
		name  string
		hosts []byte
		env   []string
	}{
		{
			name:  "hosts_hijack",
			hosts: []byte("127.0.0.1 cloudcode-pa.googleapis.com\n"),
		},
		{
			name: "node_tls_reject_unauthorized_zero",
			env:  []string{"NODE_TLS_REJECT_UNAUTHORIZED=0"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var currentHosts []byte
			var currentEnv []string
			prevHosts := hostsFileReader
			prevEnv := environSource
			prevWinINet := winINetProxyProbe
			prevUsageErr := usageSourceErr
			prevUsage := usageSource
			hostsFileReader = func() ([]byte, error) { return slices.Clone(currentHosts), nil }
			environSource = func() []string { return slices.Clone(currentEnv) }
			winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }

			now := time.Now()
			var cliCalls atomic.Int32
			usageSource = nil
			usageSourceErr = func(context.Context, paths) ([]byte, error) {
				cliCalls.Add(1)
				return quotaDocument(now), nil
			}
			t.Cleanup(func() {
				hostsFileReader = prevHosts
				environSource = prevEnv
				winINetProxyProbe = prevWinINet
				usageSourceErr = prevUsageErr
				usageSource = prevUsage
			})

			dirs := testPaths(t)
			stubIdentity(t, account)
			family := newFakeFamily(now)
			srv := httptest.NewServer(family)
			t.Cleanup(srv.Close)
			if _, err := dirs.join(srv.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
				t.Fatal(err)
			}
			// Remove any existing quota.json so we can verify none is written.
			quotaPath := filepath.Join(dirs.data, quotaCacheFile)
			_ = os.Remove(quotaPath)

			currentHosts = tc.hosts
			currentEnv = tc.env

			panelRes := dirs.panelStatus()
			if panelRes.ReportState != proxyEnvBlocked.Error() {
				t.Fatalf("panelStatus().ReportState = %q, want %q", panelRes.ReportState, proxyEnvBlocked.Error())
			}
			if panelRes.Report != nil {
				t.Fatalf("expected nil panel Report when blocked, got %+v", panelRes.Report)
			}

			member, _ := dirs.loadStatus()
			if _, err := dirs.quotaWithTimeoutErr(t.Context(), member, account, 5*time.Second); !errors.Is(err, proxyEnvBlocked) {
				t.Fatalf("quotaWithTimeoutErr() err = %v, want %v", err, proxyEnvBlocked)
			}
			if got := cliCalls.Load(); got != 0 {
				t.Fatalf("expected 0 external CLI calls when blocked, got %d", got)
			}
			if _, err := os.Stat(quotaPath); !os.IsNotExist(err) {
				t.Fatalf("expected quota.json not written when blocked, stat err=%v", err)
			}
		})
	}

	t.Run("mid_flight_block_during_cli_prevents_quota_json_write", func(t *testing.T) {
		var currentHosts []byte
		prevHosts := hostsFileReader
		prevWinINet := winINetProxyProbe
		prevUsageErr := usageSourceErr
		prevUsage := usageSource
		hostsFileReader = func() ([]byte, error) { return slices.Clone(currentHosts), nil }
		winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }
		now := time.Now()
		usageSource = nil
		usageSourceErr = func(context.Context, paths) ([]byte, error) {
			// Simulate hosts hijack occurring while external CLI is running.
			currentHosts = []byte("127.0.0.1 cloudcode-pa.googleapis.com\n")
			return quotaDocument(now), nil
		}
		t.Cleanup(func() {
			hostsFileReader = prevHosts
			winINetProxyProbe = prevWinINet
			usageSourceErr = prevUsageErr
			usageSource = prevUsage
		})

		dirs := testPaths(t)
		stubIdentity(t, account)
		family := newFakeFamily(now)
		srv := httptest.NewServer(family)
		t.Cleanup(srv.Close)
		if _, err := dirs.join(srv.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
			t.Fatal(err)
		}
		quotaPath := filepath.Join(dirs.data, quotaCacheFile)
		_ = os.Remove(quotaPath)

		member, _ := dirs.loadStatus()
		if _, err := dirs.quotaWithTimeoutErr(t.Context(), member, account, 5*time.Second); !errors.Is(err, proxyEnvBlocked) {
			t.Fatalf("expected proxyEnvBlocked on mid-flight hijack, got %v", err)
		}
		if _, err := os.Stat(quotaPath); !os.IsNotExist(err) {
			t.Fatalf("expected quota.json not written after mid-flight hijack, stat err=%v", err)
		}
	})
}

func TestVerifyMidSyncBlockRefreshesAuditAndReportsPolicy(t *testing.T) {
	var currentHosts []byte
	prevHosts := hostsFileReader
	prevWinINet := winINetProxyProbe
	hostsFileReader = func() ([]byte, error) { return slices.Clone(currentHosts), nil }
	winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }
	t.Cleanup(func() {
		hostsFileReader = prevHosts
		winINetProxyProbe = prevWinINet
	})

	now := time.Now()
	dirs := testPaths(t)
	stubIdentity(t, account)
	family := newFakeFamily(now)

	var mu sync.Mutex
	var policyCalls []clientHello
	var checkCount atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/policy":
			body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
			var hello clientHello
			if !strict(body, &hello) {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			policyCalls = append(policyCalls, hello)
			mu.Unlock()
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 240, UploadAllowed: true})
			return
		case "/v1/check":
			if checkCount.Add(1) == 1 {
				// Inject hosts hijack mid-sync during verify()'s member.check().
				currentHosts = []byte("127.0.0.1 cloudcode-pa.googleapis.com\n")
			}
		}
		family.ServeHTTP(rw, req)
	}))
	t.Cleanup(server.Close)

	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	cacheQuota(t, dirs, now)
	seedVerifiedCall(t, dirs, now, "response-mid-sync-verify-1")

	st := dirs.syncRun(true)
	if st.State != proxyEnvBlocked.Error() {
		t.Fatalf("st.State = %q, want %q", st.State, proxyEnvBlocked.Error())
	}
	wantTag := "hosts-hijack:cloudcode-pa.googleapis.com->loopback"
	if !slices.Contains(st.Audit, wantTag) {
		t.Fatalf("st.Audit = %v, want %q", st.Audit, wantTag)
	}
	if st.Skipped[proxyEnvBlocked.Error()] != 1 || st.Skipped["hosts-hijack"] != 1 {
		t.Fatalf("st.Skipped = %+v, want proxy-env-blocked=1 and hosts-hijack=1", st.Skipped)
	}
	if len(family.uploads) != 0 {
		t.Fatalf("expected 0 uploads after mid-sync block, got %d", len(family.uploads))
	}

	// Persisted state must also reflect the updated Audit and LastState.
	persisted := dirs.currentStatus()
	if persisted.State != proxyEnvBlocked.Error() || !slices.Contains(persisted.Audit, wantTag) {
		t.Fatalf("persisted status = %+v, want blocked with %q", persisted, wantTag)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(policyCalls) < 2 {
		t.Fatalf("expected at least 2 /v1/policy calls (initial + mid-sync blocked report), got %+v", policyCalls)
	}
	last := policyCalls[len(policyCalls)-1]
	if last.State != proxyEnvBlocked.Error() || !slices.Contains(last.Audit, wantTag) {
		t.Fatalf("last /v1/policy call = %+v, want state=%q audit containing %q", last, proxyEnvBlocked.Error(), wantTag)
	}
}

func TestPersistDesktopLogEntriesBlocksWhenEnvAuditBlocked(t *testing.T) {
	t.Run("blocked_before_call_leaves_anchor_file_unmodified", func(t *testing.T) {
		stubAuditSources(t, nil, winINetProxyConfig{})
		now := time.Now()
		dirs, _, _ := joinedPanel(t, now)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		anchorPath := filepath.Join(dirs.data, anchorFile)

		// Seed an initial clean anchor so we can verify the file is untouched when blocked.
		if err := dirs.persistDesktopLogEntries(t.Context(), root, nil, account, anchorBinding(account), map[string]time.Time{
			"resp-clean-before-block": now.Add(-2 * time.Minute),
		}, now); err != nil {
			t.Fatalf("initial clean persistDesktopLogEntries failed: %v", err)
		}
		beforeBytes, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatalf("read anchor file before block: %v", err)
		}

		t.Setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
		err = dirs.persistDesktopLogEntries(t.Context(), root, nil, account, anchorBinding(account), map[string]time.Time{
			"resp-blocked-entry": now.Add(-time.Minute),
		}, now)
		if !errors.Is(err, proxyEnvBlocked) {
			t.Fatalf("persistDesktopLogEntries() err = %v, want %v", err, proxyEnvBlocked)
		}
		afterBytes, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatalf("read anchor file after block: %v", err)
		}
		if string(beforeBytes) != string(afterBytes) {
			t.Fatalf("anchor file was modified despite blocked env audit")
		}
	})

	t.Run("blocked_after_lock_before_persist_leaves_anchor_file_unmodified", func(t *testing.T) {
		var currentHosts []byte
		prevHosts := hostsFileReader
		prevWinINet := winINetProxyProbe
		hostsFileReader = func() ([]byte, error) { return slices.Clone(currentHosts), nil }
		winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }
		t.Cleanup(func() {
			hostsFileReader = prevHosts
			winINetProxyProbe = prevWinINet
		})

		now := time.Now()
		dirs, _, _ := joinedPanel(t, now)
		writeDesktopProfile(t, dirs, account)
		root := filepath.Join(dirs.roaming, "Antigravity")
		anchorPath := filepath.Join(dirs.data, anchorFile)

		if err := dirs.persistDesktopLogEntries(t.Context(), root, nil, account, anchorBinding(account), map[string]time.Time{
			"resp-clean-seed": now.Add(-2 * time.Minute),
		}, now); err != nil {
			t.Fatalf("seed persistDesktopLogEntries failed: %v", err)
		}
		beforeBytes, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatalf("read anchor file: %v", err)
		}

		// Trigger hosts hijack inside the guard callback executed after lock acquisition,
		// so the pre-persistAnchorsUnlocked recheck must catch it and abort the write.
		guardCalls := 0
		guard := func(d paths) error {
			guardCalls++
			if d.hasHeldLock(desktopEvidenceLockFile) {
				currentHosts = []byte("127.0.0.1 cloudcode-pa.googleapis.com\n")
			}
			return nil
		}
		err = dirs.persistDesktopLogEntries(t.Context(), root, guard, account, anchorBinding(account), map[string]time.Time{
			"resp-mid-lock-blocked": now.Add(-time.Minute),
		}, now)
		if !errors.Is(err, proxyEnvBlocked) {
			t.Fatalf("persistDesktopLogEntries() err = %v, want %v (guardCalls=%d)", err, proxyEnvBlocked, guardCalls)
		}
		afterBytes, err := os.ReadFile(anchorPath)
		if err != nil {
			t.Fatalf("read anchor file after mid-lock block: %v", err)
		}
		if string(beforeBytes) != string(afterBytes) {
			t.Fatalf("anchor file was modified despite mid-lock hosts hijack")
		}
	})
}

func TestAuditHostsContentStreamingLongLines(t *testing.T) {
	longComment := "#" + strings.Repeat("c", 320<<10) + "\n"
	longNonTargetLine := "127.0.0.1 " + strings.Repeat("alias.local ", 28000) + "\n"
	longTargetSameLine := "127.0.0.1 " + strings.Repeat("alias.local ", 28000) + "cloudcode-pa.googleapis.com\n"
	longInlineComment := "127.0.0.1 cloudcode-pa.googleapis.com #" + strings.Repeat("x", 320<<10) + "\r\n::1 daily-cloudcode-pa.googleapis.com"

	cases := []struct {
		name  string
		hosts string
		want  []string
	}{
		{
			name:  "over_300kib_comment_before_hijacks",
			hosts: longComment + "127.0.0.1 cloudcode-pa.googleapis.com\n::1 daily-cloudcode-pa.googleapis.com\n",
			want: []string{
				"cloudcode-pa.googleapis.com->loopback",
				"daily-cloudcode-pa.googleapis.com->loopback",
			},
		},
		{
			name:  "over_300kib_non_target_line_before_hijacks",
			hosts: longNonTargetLine + "192.168.1.50 cloudcode-pa.googleapis.com\n100.64.0.1 daily-cloudcode-pa.googleapis.com",
			want: []string{
				"cloudcode-pa.googleapis.com->private",
				"daily-cloudcode-pa.googleapis.com->cgnat",
			},
		},
		{
			name:  "over_300kib_line_with_trailing_target_host",
			hosts: longTargetSameLine,
			want:  []string{"cloudcode-pa.googleapis.com->loopback"},
		},
		{
			name:  "over_300kib_inline_comment_crlf_and_eof_no_newline",
			hosts: longInlineComment,
			want: []string{
				"cloudcode-pa.googleapis.com->loopback",
				"daily-cloudcode-pa.googleapis.com->loopback",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := auditHostsContent([]byte(tc.hosts))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("auditHostsContent() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReadHostsFileAndFailClosedAudit(t *testing.T) {
	t.Run("missing_file_returns_nil_without_blocking", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist-hosts")
		data, err := readHostsFile(missing)
		if err != nil || data != nil {
			t.Fatalf("readHostsFile(missing) = (%d bytes, %v), want (nil, nil)", len(data), err)
		}
	})

	t.Run("exact_limit_allowed_and_over_limit_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		exactPath := filepath.Join(dir, "exact-hosts")
		exactData := bytes.Repeat([]byte("#"), maxHostsFileBytes)
		if err := os.WriteFile(exactPath, exactData, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readHostsFile(exactPath)
		if err != nil {
			t.Fatalf("readHostsFile(exact 4MiB) unexpected err = %v", err)
		}
		if len(got) != maxHostsFileBytes {
			t.Fatalf("len(got) = %d, want %d", len(got), maxHostsFileBytes)
		}

		overPath := filepath.Join(dir, "over-hosts")
		overData := append(bytes.Repeat([]byte("#"), maxHostsFileBytes), '\n')
		if err := os.WriteFile(overPath, overData, 0o600); err != nil {
			t.Fatal(err)
		}
		gotOver, err := readHostsFile(overPath)
		if !errors.Is(err, errHostsFileTruncated) {
			t.Fatalf("readHostsFile(4MiB+1) err = %v, want %v", err, errHostsFileTruncated)
		}
		if len(gotOver) != maxHostsFileBytes {
			t.Fatalf("len(gotOver) = %d, want %d", len(gotOver), maxHostsFileBytes)
		}
	})

	t.Run("unreadable_directory_path_returns_error", func(t *testing.T) {
		dir := t.TempDir()
		_, err := readHostsFile(dir)
		if err == nil {
			t.Fatalf("expected error reading directory as hosts file, got nil")
		}
	})

	t.Run("runEnvAudit_and_syncRun_fail_closed_on_read_err_and_truncation", func(t *testing.T) {
		const secretPath = `/secret/private/hosts-path-99123`
		cases := []struct {
			name       string
			reader     func() ([]byte, error)
			wantReason string
			wantExtra  string
		}{
			{
				name: "permission_error",
				reader: func() ([]byte, error) {
					return nil, fmt.Errorf("open %s: %w", secretPath, os.ErrPermission)
				},
				wantReason: "hosts-hijack:audit-unreadable",
			},
			{
				name: "io_error",
				reader: func() ([]byte, error) {
					return nil, fmt.Errorf("read %s: %w", secretPath, io.ErrUnexpectedEOF)
				},
				wantReason: "hosts-hijack:audit-unreadable",
			},
			{
				name: "truncated_over_4mib",
				reader: func() ([]byte, error) {
					return []byte("127.0.0.1 localhost\n"), errHostsFileTruncated
				},
				wantReason: "hosts-hijack:audit-truncated",
			},
			{
				name: "truncated_with_prefix_hijack",
				reader: func() ([]byte, error) {
					return []byte("127.0.0.1 cloudcode-pa.googleapis.com\n"), errHostsFileTruncated
				},
				wantReason: "hosts-hijack:audit-truncated",
				wantExtra:  "hosts-hijack:cloudcode-pa.googleapis.com->loopback",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				prevHosts := hostsFileReader
				prevWinINet := winINetProxyProbe
				prevEnv := environSource
				hostsFileReader = tc.reader
				winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }
				environSource = func() []string { return nil }
				t.Cleanup(func() {
					hostsFileReader = prevHosts
					winINetProxyProbe = prevWinINet
					environSource = prevEnv
				})

				res := runEnvAudit()
				if !res.Blocked {
					t.Fatalf("runEnvAudit().Blocked = false, want true (res=%+v)", res)
				}
				if !slices.Contains(res.Reasons, tc.wantReason) {
					t.Fatalf("runEnvAudit().Reasons = %v, want %q", res.Reasons, tc.wantReason)
				}
				if tc.wantExtra != "" && !slices.Contains(res.Reasons, tc.wantExtra) {
					t.Fatalf("runEnvAudit().Reasons = %v, want %q", res.Reasons, tc.wantExtra)
				}
				sanitized := sanitizePolicyAudit(res.diagnosticSummary())
				if !slices.Contains(sanitized, tc.wantReason) {
					t.Fatalf("sanitizePolicyAudit() = %v, want %q preserved", sanitized, tc.wantReason)
				}

				now := time.Now()
				dirs, _, family := joinedPanel(t, now)
				seedVerifiedCall(t, dirs, now, "response-fail-closed-"+tc.name)
				st := dirs.syncRun(true)
				if st.State != proxyEnvBlocked.Error() {
					t.Fatalf("syncRun().State = %q, want %q", st.State, proxyEnvBlocked.Error())
				}
				if st.Skipped[proxyEnvBlocked.Error()] != 1 || st.Skipped["hosts-hijack"] < 1 {
					t.Fatalf("syncRun().Skipped = %+v, want proxy-env-blocked=1 and hosts-hijack>=1", st.Skipped)
				}
				if len(family.uploads) != 0 {
					t.Fatalf("expected 0 uploads when hosts audit fails closed, got %d", len(family.uploads))
				}
				raw, _ := json.Marshal(st)
				if strings.Contains(string(raw), secretPath) {
					t.Fatalf("status JSON leaked local path %q: %s", secretPath, string(raw))
				}
			})
		}
	})
}

func TestBlockedAuditSkipsIncludesTLSDisableVars(t *testing.T) {
	skips := blockedAuditSkips(envAuditResult{
		Blocked:        true,
		EndpointVars:   []string{"CODE_ASSIST_ENDPOINT"},
		TLSDisableVars: []string{"NODE_TLS_REJECT_UNAUTHORIZED"},
		HostsHijacks:   []string{"audit-truncated"},
	})
	if skips[proxyEnvBlocked.Error()] != 1 ||
		skips["env-endpoint-override"] != 1 ||
		skips["env-tls-disable"] != 1 ||
		skips["hosts-hijack"] != 1 {
		t.Fatalf("blockedAuditSkips() = %+v, want all blocking categories counted", skips)
	}

	stubAuditSources(t, nil, winINetProxyConfig{})
	prevEnv := environSource
	environSource = func() []string { return []string{"NODE_TLS_REJECT_UNAUTHORIZED=0"} }
	t.Cleanup(func() { environSource = prevEnv })

	now := time.Now()
	dirs, _, family := joinedPanel(t, now)
	seedVerifiedCall(t, dirs, now, "response-tls-skip-count-1")
	st := dirs.syncRun(true)
	if st.State != proxyEnvBlocked.Error() {
		t.Fatalf("syncRun().State = %q, want %q", st.State, proxyEnvBlocked.Error())
	}
	if st.Skipped["env-tls-disable"] != 1 {
		t.Fatalf("syncRun().Skipped = %+v, want env-tls-disable=1", st.Skipped)
	}
	if len(family.uploads) != 0 {
		t.Fatalf("expected 0 uploads, got %d", len(family.uploads))
	}
}
