package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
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

func TestEnvSignInOverridesBlockIdentityAndSync(t *testing.T) {
	for _, envName := range agyEnvSignIns {
		t.Run(envName, func(t *testing.T) {
			stubAuditSources(t, nil, winINetProxyConfig{})
			now := time.Now()
			dirs, _, family := joinedPanel(t, now)
			seedVerifiedCall(t, dirs, now, "response-env-signin-1")

			// Whitespace-only values must NOT block identity resolution.
			t.Setenv(envName, "   \t\n  ")
			if got := dirs.login(); got != account {
				t.Fatalf("whitespace-only %s unexpectedly cleared login: got %q, want %q", envName, got, account)
			}

			// Any non-empty value must clear identity and block syncRun.
			secretVal := "super-secret-value-for-" + envName
			t.Setenv(envName, secretVal)
			if got := dirs.login(); got != "" {
				t.Fatalf("expected empty login when %s is set, got %q", envName, got)
			}
			st := dirs.syncRun(true)
			if st.State != identityMissing.Error() {
				t.Fatalf("expected state %q when %s is set, got %+v", identityMissing.Error(), envName, st)
			}
			if len(family.uploads) != 0 {
				t.Fatalf("expected 0 uploads when %s is set, got %d", envName, len(family.uploads))
			}
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), secretVal) {
				t.Fatalf("status JSON leaked secret value for %s: %s", envName, string(raw))
			}
		})
	}
}

func TestAuditBlocksEndpointOverridesAndCustomCA(t *testing.T) {
	blockingVars := []struct {
		name      string
		value     string
		wantSkip  string
		wantAudit string
	}{
		{"CODE_ASSIST_ENDPOINT", "https://proxy.example.invalid", "env-endpoint-override", "endpoint-override:CODE_ASSIST_ENDPOINT"},
		{"GOOGLE_GEMINI_BASE_URL", "https://proxy.example.invalid/v1", "env-endpoint-override", "endpoint-override:GOOGLE_GEMINI_BASE_URL"},
		{"GEMINI_API_BASE_URL", "http://127.0.0.1:8080", "env-endpoint-override", "endpoint-override:GEMINI_API_BASE_URL"},
		{"SSL_CERT_FILE", "/tmp/mitm-ca.pem", "env-custom-ca", "custom-ca:SSL_CERT_FILE"},
		{"NODE_EXTRA_CA_CERTS", "/tmp/mitm-node-ca.pem", "env-custom-ca", "custom-ca:NODE_EXTRA_CA_CERTS"},
		{"REQUESTS_CA_BUNDLE", "/tmp/mitm-req-ca.pem", "env-custom-ca", "custom-ca:REQUESTS_CA_BUNDLE"},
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
		t.Fatalf("expected regular proxy without custom CA / hosts hijack to be allowed, got %+v", res)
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
