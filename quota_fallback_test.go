package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUsageEnvPreservesProxyVarsAndFiltersSecrets(t *testing.T) {
	input := []string{
		"SystemRoot=C:\\Windows",
		"PATH=C:\\Windows\\System32",
		"HTTP_PROXY=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://127.0.0.1:7890",
		"ALL_PROXY=socks5://127.0.0.1:7891",
		"NO_PROXY=localhost,127.0.0.1",
		"SECRET_API_KEY=should-not-pass",
		"EMPTY_VAR=",
	}
	got := usageEnv(input)
	envMap := map[string]string{}
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		envMap[k] = v
	}
	for _, want := range []string{"SystemRoot", "PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
		if envMap[want] == "" {
			t.Fatalf("expected %s to be preserved, got %v", want, got)
		}
	}
	if _, leaked := envMap["SECRET_API_KEY"]; leaked {
		t.Fatalf("non-allowlisted secret leaked into cmd.Env: %v", got)
	}

	// Lowercase proxy variable names must also be preserved.
	lowerInput := []string{
		"http_proxy=http://127.0.0.1:10809",
		"https_proxy=http://127.0.0.1:10809",
		"all_proxy=socks5://127.0.0.1:10808",
		"no_proxy=127.0.0.1",
		"GOOGLE_API_KEY=nope",
	}
	lowerGot := usageEnv(lowerInput)
	lowerMap := map[string]string{}
	for _, entry := range lowerGot {
		k, v, _ := strings.Cut(entry, "=")
		lowerMap[k] = v
	}
	for _, want := range []string{"http_proxy", "https_proxy", "all_proxy", "no_proxy"} {
		if lowerMap[want] == "" {
			t.Fatalf("expected lowercase %s to be preserved, got %v", want, lowerGot)
		}
	}
	if _, leaked := lowerMap["GOOGLE_API_KEY"]; leaked {
		t.Fatalf("secret leaked in lowercase test: %v", lowerGot)
	}
}

func TestFindAgyExeFallbackOrder(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("agy.exe fallback order assertions require windows")
	}
	dirs := testPaths(t)
	if got := dirs.findAgyExe(); got != "" {
		t.Fatalf("expected empty when no agy.exe exists, got %q", got)
	}
	if _, err := dirs.runUsageWithErr(t.Context()); !errors.Is(err, quotaNoExe) {
		t.Fatalf("expected quota:no_exe when missing, got %v", err)
	}

	// 1. Fallback to %USERPROFILE%\.local\bin\agy.exe
	homeBin := filepath.Join(dirs.home, ".local", "bin", "agy.exe")
	if err := os.MkdirAll(filepath.Dir(homeBin), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(homeBin, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := dirs.findAgyExe(); got != homeBin {
		t.Fatalf("expected fallback to %%USERPROFILE%%\\.local\\bin\\agy.exe, got %q", got)
	}

	// 2. PATH takes precedence over .local\bin
	pathDir := t.TempDir()
	pathBin := filepath.Join(pathDir, "agy.exe")
	if err := os.WriteFile(pathBin, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir)
	if got := dirs.findAgyExe(); !strings.EqualFold(got, pathBin) {
		t.Fatalf("expected PATH agy.exe %q, got %q", pathBin, got)
	}

	// 3. %LOCALAPPDATA%\agy\bin\agy.exe takes highest precedence
	localBin := filepath.Join(dirs.local, "agy", "bin", "agy.exe")
	if err := os.MkdirAll(filepath.Dir(localBin), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localBin, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := dirs.findAgyExe(); got != localBin {
		t.Fatalf("expected %%LOCALAPPDATA%%\\agy\\bin\\agy.exe %q, got %q", localBin, got)
	}
}

// strictServerSnapshotCheck mirrors D:\magpie-plus\internal\family\report.go
// Snapshot.valid() + invite.go Permit.accepts() + weekly.go putDevice()
// invariants on the exact JSON wire payload emitted by the client.
func strictServerSnapshotCheck(t *testing.T, raw []byte, grant permit, now time.Time) snapshot {
	t.Helper()
	var wire struct {
		Basis   string `json:"basis"`
		At      int64  `json:"at"`
		Windows []struct {
			Pool         string        `json:"pool"`
			Codes        []string      `json:"codes"`
			Read         int64         `json:"read"`
			Reset        int64         `json:"reset"`
			Used         *float64      `json:"used"`
			Conflict     bool          `json:"conflict,omitempty"`
			Recovered    bool          `json:"recovered,omitempty"`
			Last         int64         `json:"last"`
			AtRead       float64       `json:"atRead"`
			Previous     []closed      `json:"previous,omitempty"`
			Buckets      []usageBucket `json:"buckets,omitempty"`
			CoverageFrom int64         `json:"coverageFrom,omitempty"`
			amount
		} `json:"windows"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil || dec.Decode(new(any)) != io.EOF {
		t.Fatalf("server decode(DisallowUnknownFields) rejected payload: %v", err)
	}
	if wire.Basis != basis || wire.At <= 0 || wire.Windows == nil || len(wire.Windows) > 32 {
		t.Fatalf("server Snapshot.valid() rejected header: %+v", wire)
	}
	if wire.At > now.Add(5*time.Minute).UnixMilli() || wire.At < now.Add(-24*time.Hour).UnixMilli() {
		t.Fatalf("server timestamp bounds rejected At=%d now=%d", wire.At, now.UnixMilli())
	}
	if wire.At < grant.From || wire.At >= grant.Until {
		t.Fatalf("server Permit.accepts() rejected At=%d permit=[%d,%d)", wire.At, grant.From, grant.Until)
	}
	seen := map[string]bool{}
	for _, w := range wire.Windows {
		start := w.Reset - week
		if w.CoverageFrom != 0 || !validPool(w.Pool) || seen[w.Pool] || len(w.Codes) != 1 || w.Codes[0] != grant.Code {
			t.Fatalf("server rejected pool/codes: %+v", w)
		}
		if w.Read <= 0 || w.Read > wire.At || w.Read < start || w.Read >= w.Reset || w.Read < grant.From {
			t.Fatalf("server rejected window.Read=%d (snap.At=%d start=%d reset=%d permit.From=%d)", w.Read, wire.At, start, w.Reset, grant.From)
		}
		if w.Used == nil || !(*w.Used >= 0 && *w.Used <= 100) {
			t.Fatalf("server rejected window.Used=%v", w.Used)
		}
		if !(w.AtRead >= 0 && w.AtRead <= w.total()+1e-7) {
			t.Fatalf("server rejected window.AtRead=%v total=%v", w.AtRead, w.total())
		}
		if w.Last > wire.At || w.Last >= w.Reset || (w.Last != 0 && w.Last < start) ||
			(w.Last == 0 && (w.total() > 0 || w.Unpriced > 0)) ||
			(w.Last <= w.Read && w.total()-w.AtRead > 1e-7) {
			t.Fatalf("server rejected window.Last=%d Read=%d AtRead=%v total=%v", w.Last, w.Read, w.AtRead, w.total())
		}
		if w.Last != 0 && w.Last < grant.usageFrom() {
			t.Fatalf("server Permit.accepts rejected Last=%d < usageFrom=%d", w.Last, grant.usageFrom())
		}
		if start < grant.usageFrom() && !w.Incomplete {
			t.Fatalf("server Permit.accepts rejected missing Incomplete flag for start=%d < usageFrom=%d", start, grant.usageFrom())
		}
		if len(w.Buckets) > maxBuckets {
			t.Fatalf("server rejected too many buckets: %d", len(w.Buckets))
		}
		minBucketAt := start/1000 - bucketSeconds
		var prevAt int64
		var bucketUSD float64
		var bucketTokens int64
		for _, b := range w.Buckets {
			if b.At <= 0 || b.Input < 0 || b.Output < 0 || b.Cache < 0 ||
				b.InputTokens < 0 || b.OutputTokens < 0 || b.CacheTokens < 0 ||
				b.At <= prevAt || b.At < minBucketAt || b.At*1000 >= w.Reset || b.At*1000 > wire.At {
				t.Fatalf("server rejected bucket %+v (prevAt=%d min=%d reset=%d snap.At=%d)", b, prevAt, minBucketAt, w.Reset, wire.At)
			}
			prevAt = b.At
			bucketUSD += b.total()
			bucketTokens += b.totalTokens()
		}
		if bucketUSD > w.total()+1e-3 || bucketUSD > 1e8 || bucketTokens > 1e14 {
			t.Fatalf("server rejected bucket totals usd=%v windowUSD=%v tokens=%d", bucketUSD, w.total(), bucketTokens)
		}
		seen[w.Pool] = true
	}
	var snap snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	return snap
}

type fallbackFamilyServer struct {
	mu             sync.Mutex
	secret         string
	upload         string
	permit         permit
	serverPools    []memberPool
	acceptQuotaSub bool
	policyStates   []string
	rawUploads     [][]byte
	uploads        []snapshot
	cycleRead      map[string]int64
	cycleUsed      map[string]float64
	cycleConflict  map[string]bool
	cycleRecovered map[string]bool
}

func newFallbackFamilyServer(now time.Time) *fallbackFamilyServer {
	return &fallbackFamilyServer{
		secret:         strings.Repeat("a", 64),
		upload:         strings.Repeat("b", 64),
		permit:         testPermit(now),
		cycleRead:      map[string]int64{},
		cycleUsed:      map[string]float64{},
		cycleConflict:  map[string]bool{},
		cycleRecovered: map[string]bool{},
	}
}

func (srv *fallbackFamilyServer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	switch req.URL.Path {
	case "/v1/redeem":
		if token != proof(srv.secret, account) {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(rw).Encode(redemption{Permit: srv.permit, Upload: srv.upload})
	case "/v1/policy":
		if token != srv.upload {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 4096))
		var hello clientHello
		if !strict(body, &hello) {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		srv.policyStates = append(srv.policyStates, hello.State)
		allowed := map[string]bool{
			"": true, "waiting": true, "sent": true, "offline": true, "view-only": true,
			"quota": true, "evidence": true, "refresh": true, "update-failed": true,
			"storage": true, "identity": true, "integrity": true,
		}
		if srv.acceptQuotaSub {
			for _, s := range []string{"quota:no_exe", "quota:timeout", "quota:exec_err", "quota:parse_err", "quota:email_mismatch", "quota:no_reset"} {
				allowed[s] = true
			}
		}
		if !allowed[hello.State] {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
	case "/v1/check":
		if token != srv.upload {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		if req.Header.Get("Accept") == reportMediaType {
			report := familyReport{
				Group:         "TestFamily",
				Now:           time.Now().UnixMilli(),
				UploadAllowed: true,
				Pools:         srv.serverPools,
				Members:       []memberRow{{Name: "Owner"}, {Name: "Member", You: true}},
			}
			rw.Header().Set("Content-Type", reportMediaType)
			_ = json.NewEncoder(rw).Encode(report)
			return
		}
		_ = json.NewEncoder(rw).Encode(srv.permit)
	case "/v1/usage":
		if token != srv.upload {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 256<<10))
		var snap snapshot
		if !strict(body, &snap) || !snapshotValid(snap) || !srv.permit.accepts(snap) {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		srv.rawUploads = append(srv.rawUploads, body)
		srv.uploads = append(srv.uploads, snap)
		// Mirror weekly.go putDevice quota state transitions.
		for _, w := range snap.Windows {
			prevRead := srv.cycleRead[w.Pool]
			prevUsed := srv.cycleUsed[w.Pool]
			switch {
			case prevRead == 0:
				srv.cycleRead[w.Pool] = w.Read
				srv.cycleUsed[w.Pool] = w.Used
			case w.Read < prevRead:
				if w.Used > prevUsed {
					srv.cycleRecovered[w.Pool] = true
				}
			case w.Read == prevRead:
				if prevUsed != w.Used {
					srv.cycleConflict[w.Pool] = true
				}
			default:
				if w.Used < prevUsed {
					srv.cycleRecovered[w.Pool] = true
				}
				srv.cycleRead[w.Pool] = w.Read
				srv.cycleUsed[w.Pool] = w.Used
			}
		}
		rw.WriteHeader(http.StatusNoContent)
	default:
		rw.WriteHeader(http.StatusForbidden)
	}
}

func TestServerFallbackUnblocksUsageUploadWhenLocalQuotaFails(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	reset := now.Add(4 * 24 * time.Hour).UnixMilli()
	vpsRead := now.Add(-3 * time.Minute).UnixMilli()
	vpsUsed := 37.5
	claudeUsed := 12.25

	cases := []struct {
		name      string
		localFail func(context.Context, paths) ([]byte, error)
		poolRead  int64
		wantRead  int64 // 0 means exact vpsRead
	}{
		{
			name:      "local nil/exec_err with fresh VPS reading",
			localFail: func(context.Context, paths) ([]byte, error) { return nil, quotaExecErr },
			poolRead:  vpsRead,
			wantRead:  vpsRead,
		},
		{
			name:      "local timeout with fresh VPS reading",
			localFail: func(context.Context, paths) ([]byte, error) { return nil, context.DeadlineExceeded },
			poolRead:  vpsRead,
			wantRead:  vpsRead,
		},
		{
			name:      "local no_exe with newly-joined permit (p.Read < permit.From)",
			localFail: func(context.Context, paths) ([]byte, error) { return nil, quotaNoExe },
			poolRead:  now.Add(-2 * time.Hour).UnixMilli(), // older than permit.From (now - 1h)
			wantRead:  -1,                                  // expects clamp to permit.From
		},
		{
			name:      "local timeout with minor positive server clock skew",
			localFail: func(context.Context, paths) ([]byte, error) { return nil, quotaTimeout },
			poolRead:  now.Add(15 * time.Second).UnixMilli(),
			wantRead:  -2, // expects clamp to <= snap.At
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFallbackFamilyServer(now)
			srv.serverPools = []memberPool{
				{
					Name:        "Gemini",
					Start:       reset - week,
					Reset:       reset,
					Read:        tc.poolRead,
					Used:        &vpsUsed,
					QuotaSource: "vps-gcp-agy",
				},
				{
					Name:        "Claude & GPT",
					Start:       reset - week,
					Reset:       reset,
					Read:        tc.poolRead,
					Used:        &claudeUsed,
					QuotaSource: "vps-gcp-agy",
				},
			}
			// Seed server ledger with official VPS reading to confirm fallback does NOT conflict or corrupt it.
			if tc.poolRead >= srv.permit.From && tc.poolRead <= now.UnixMilli() {
				srv.cycleRead["Gemini"] = tc.poolRead
				srv.cycleUsed["Gemini"] = vpsUsed
				srv.cycleRead["Claude & GPT"] = tc.poolRead
				srv.cycleUsed["Claude & GPT"] = claudeUsed
			}

			httpSrv := httptest.NewServer(srv)
			t.Cleanup(httpSrv.Close)

			dirs := testPaths(t)
			stubIdentity(t, account)

			prevErr := usageSourceErr
			usageSourceErr = tc.localFail
			t.Cleanup(func() { usageSourceErr = prevErr })

			cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
			writeLog(t, cli, account, "response-fb-001", "response-fb-002")
			writeStep(t, cli, "conv-fb", "response-fb-001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 200000, Output: 50000, Read: 1000000})
			writeStep(t, cli, "conv-fb", "response-fb-002", "claude-opus-5-5", now.Add(-8*time.Minute), tokens{Input: 100000, Output: 20000, Read: 500000})

			invite := httpSrv.URL + "#" + srv.secret + srv.permit.Code
			if _, err := dirs.join(invite, scope{CLI: true}); err != nil {
				t.Fatalf("join failed: %v", err)
			}

			st := dirs.syncRun(true)
			if st.State != "sent" {
				t.Fatalf("expected fallback sync to succeed with state=sent, got %+v", st)
			}
			if len(srv.rawUploads) != 1 {
				t.Fatalf("expected 1 upload, got %d", len(srv.rawUploads))
			}

			snap := strictServerSnapshotCheck(t, srv.rawUploads[0], srv.permit, time.Now())
			if len(snap.Windows) != 2 {
				t.Fatalf("expected 2 uploaded pool windows (Gemini + Claude & GPT), got %d: %+v", len(snap.Windows), snap.Windows)
			}

			byPool := map[string]window{}
			for _, w := range snap.Windows {
				byPool[w.Pool] = w
			}
			gem := byPool["Gemini"]
			if gem.total() <= 0 || gem.InputTokens != 200000 || gem.OutputTokens != 50000 || gem.CacheTokens != 1000000 {
				t.Fatalf("Gemini verified USD/tokens missing: %+v", gem)
			}
			if len(gem.Models) != 1 || gem.Models[0].Model != "gemini-4-neon" {
				t.Fatalf("Gemini models missing: %+v", gem.Models)
			}
			if len(gem.Buckets) == 0 || gem.Buckets[0].total() <= 0 || gem.Buckets[0].totalTokens() != 1250000 {
				t.Fatalf("Gemini 30m buckets missing: %+v", gem.Buckets)
			}
			if math.Abs(gem.Used-vpsUsed) > 1e-9 {
				t.Fatalf("Gemini Used corrupted: got %v want %v", gem.Used, vpsUsed)
			}

			claude := byPool["Claude & GPT"]
			if claude.total() <= 0 || claude.InputTokens != 100000 || claude.OutputTokens != 20000 || claude.CacheTokens != 500000 {
				t.Fatalf("Claude & GPT verified USD/tokens missing: %+v", claude)
			}
			if len(claude.Models) != 1 || claude.Models[0].Model != "claude-opus-5-5" {
				t.Fatalf("Claude & GPT models missing: %+v", claude.Models)
			}

			switch tc.wantRead {
			case -1:
				if gem.Read != srv.permit.From {
					t.Fatalf("expected Read clamped to permit.From (%d), got %d", srv.permit.From, gem.Read)
				}
			case -2:
				if gem.Read > snap.At || gem.Read < srv.permit.From {
					t.Fatalf("expected skewed Read clamped within [permit.From, snap.At], got %d", gem.Read)
				}
			default:
				if gem.Read != tc.wantRead {
					t.Fatalf("expected exact server Read=%d, got %d", tc.wantRead, gem.Read)
				}
			}

			if srv.cycleConflict["Gemini"] || srv.cycleRecovered["Gemini"] {
				t.Fatalf("fallback upload caused server conflict=%v recovered=%v", srv.cycleConflict["Gemini"], srv.cycleRecovered["Gemini"])
			}
		})
	}
}

func TestQuotaDiagnosticCodesWhenBothLocalAndServerFail(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	expiredReset := now.Add(-time.Hour).UnixMilli()
	usedVal := 40.0

	tests := []struct {
		name      string
		source    func(context.Context, paths) ([]byte, error)
		wantState string
	}{
		{
			name:      "no_exe",
			source:    func(context.Context, paths) ([]byte, error) { return nil, quotaNoExe },
			wantState: "quota:no_exe",
		},
		{
			name:      "timeout",
			source:    func(context.Context, paths) ([]byte, error) { return nil, context.DeadlineExceeded },
			wantState: "quota:timeout",
		},
		{
			name:      "exec_err",
			source:    func(context.Context, paths) ([]byte, error) { return nil, errors.New("exit status 1") },
			wantState: "quota:exec_err",
		},
		{
			name: "parse_err_non_json",
			source: func(context.Context, paths) ([]byte, error) {
				return []byte("fatal: proxy connect refused at C:\\Users\\secret"), nil
			},
			wantState: "quota:parse_err",
		},
		{
			name: "parse_err_status_error",
			source: func(context.Context, paths) ([]byte, error) {
				return []byte(`{"status":"ERROR","command":{"name":"usage"}}`), nil
			},
			wantState: "quota:parse_err",
		},
		{
			name: "email_mismatch",
			source: func(context.Context, paths) ([]byte, error) {
				doc := strings.Replace(string(quotaDocument(now)), `"status":"SUCCESS"`, `"status":"SUCCESS","email":"wrong@example.invalid"`, 1)
				return []byte(doc), nil
			},
			wantState: "quota:email_mismatch",
		},
		{
			name: "no_reset_only_5h_bucket",
			source: func(context.Context, paths) ([]byte, error) {
				return []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Gemini Neon","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.9}]}]}}}`), nil
			},
			wantState: "quota:no_reset",
		},
		{
			name: "no_reset_untriggered_weekly",
			source: func(context.Context, paths) ([]byte, error) {
				return []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Gemini Neon","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":1}]}]}}}`), nil
			},
			wantState: "quota:no_reset",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFallbackFamilyServer(now)
			// Server has only expired or untriggered pools (no active Reset > now).
			srv.serverPools = []memberPool{
				{Name: "Gemini", Reset: expiredReset, Read: now.Add(-2 * time.Hour).UnixMilli(), Used: &usedVal},
				{Name: "Claude & GPT", Reset: 0, Read: now.Add(-time.Minute).UnixMilli(), Used: &usedVal},
			}
			httpSrv := httptest.NewServer(srv)
			t.Cleanup(httpSrv.Close)

			dirs := testPaths(t)
			stubIdentity(t, account)
			prevErr := usageSourceErr
			usageSourceErr = tc.source
			t.Cleanup(func() { usageSourceErr = prevErr })

			invite := httpSrv.URL + "#" + srv.secret + srv.permit.Code
			if _, err := dirs.join(invite, scope{CLI: true}); err != nil {
				t.Fatal(err)
			}

			st := dirs.syncRun(true)
			if st.State != tc.wantState {
				t.Fatalf("got state=%q, want %q", st.State, tc.wantState)
			}
			if len(srv.uploads) != 0 {
				t.Fatalf("expected 0 uploads when both local and server lack active reset, got %d", len(srv.uploads))
			}
			// Zero-PII check on returned status JSON.
			rawStatus, _ := json.Marshal(st)
			for _, forbidden := range []string{"@", "C:\\", "secret", "wrong", "proxy connect"} {
				if strings.Contains(string(rawStatus), forbidden) {
					t.Fatalf("status JSON leaked %q: %s", forbidden, rawStatus)
				}
			}
		})
	}
}

func TestPolicyHelloQuotaDiagnosticCompatAndStage2(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	t.Run("Stage2 server accepts quota:* directly", func(t *testing.T) {
		srv := newFallbackFamilyServer(now)
		srv.acceptQuotaSub = true
		httpSrv := httptest.NewServer(srv)
		t.Cleanup(httpSrv.Close)

		member := membership{
			Server:     httpSrv.URL,
			redemption: redemption{Permit: srv.permit, Upload: srv.upload},
		}
		plan, err := member.policy(t.Context(), clientKind, version, quotaTimeout.Error())
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("Stage 2 policy failed: err=%v plan=%+v", err, plan)
		}
		if len(srv.policyStates) != 1 || srv.policyStates[0] != "quota:timeout" {
			t.Fatalf("expected single direct quota:timeout hello, got %v", srv.policyStates)
		}
	})

	t.Run("Pre-Stage2 server falls back cleanly from quota:* to quota without failing", func(t *testing.T) {
		srv := newFallbackFamilyServer(now)
		srv.acceptQuotaSub = false
		httpSrv := httptest.NewServer(srv)
		t.Cleanup(httpSrv.Close)

		member := membership{
			Server:     httpSrv.URL,
			redemption: redemption{Permit: srv.permit, Upload: srv.upload},
		}
		plan, err := member.policy(t.Context(), clientKind, version, quotaNoExe.Error())
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("Pre-Stage2 fallback policy failed: err=%v plan=%+v", err, plan)
		}
		if len(srv.policyStates) != 2 || srv.policyStates[0] != "quota:no_exe" || srv.policyStates[1] != "quota" {
			t.Fatalf("expected fallback sequence [quota:no_exe quota], got %v", srv.policyStates)
		}
	})
}

func twoPoolQuotaDocument(geminiReset, claudeReset time.Time, geminiLeft, claudeLeft float64) []byte {
	formatBucket := func(id string, left float64, reset time.Time) string {
		if reset.IsZero() {
			return `{"id":"` + id + `","window":"weekly","remaining_fraction":` + jsonFloat(left) + `}`
		}
		return `{"id":"` + id + `","window":"weekly","remaining_fraction":` + jsonFloat(left) + `,"reset_time":"` + reset.UTC().Format(time.RFC3339Nano) + `"}`
	}
	return []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon","buckets":[` + formatBucket("gemini-weekly", geminiLeft, geminiReset) + `]},` +
		`{"name":"Claude and GPT models","description":"Models within this group: Claude Opus 5.5, Claude Sonnet 5.5","buckets":[` + formatBucket("claude-weekly", claudeLeft, claudeReset) + `]}` +
		`]}}}`)
}

func jsonFloat(v float64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestCachedQuotaHasExpiredPoolAndDetailedParsing(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	grant := testPermit(now)
	readAt := now.Add(-30 * time.Second)
	expiredReset := now.Add(-5 * time.Second)
	validReset := now.Add(3 * 24 * time.Hour)

	t.Run("one expired pool and one valid pool", func(t *testing.T) {
		doc := twoPoolQuotaDocument(expiredReset, validReset, 0.2, 0.7)
		if !cachedQuotaHasExpiredPool(doc, account, grant, readAt.UnixMilli(), now.UnixMilli()) {
			t.Fatal("expected cachedQuotaHasExpiredPool=true when Gemini pool is expired")
		}
		readings, hasExpired, err := parseUsageDetailed(doc, account, grant, now.UnixMilli())
		if err != nil {
			t.Fatalf("parseUsageDetailed failed: %v", err)
		}
		if !hasExpired {
			t.Fatal("expected hasExpired=true from parseUsageDetailed")
		}
		if len(readings) != 1 || readings[0].Pool != "Claude & GPT" {
			t.Fatalf("expected only Claude & GPT active, got %+v", readings)
		}
	})

	t.Run("expired bucket covered by valid bucket for same pool", func(t *testing.T) {
		doc := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
			`{"name":"Gemini Models","description":"Gemini Neon","buckets":[` +
			`{"id":"gemini-weekly-old","window":"weekly","remaining_fraction":0.1,"reset_time":"` + expiredReset.UTC().Format(time.RFC3339Nano) + `"},` +
			`{"id":"gemini-weekly-new","window":"weekly","remaining_fraction":0.9,"reset_time":"` + validReset.UTC().Format(time.RFC3339Nano) + `"}` +
			`]}]}}}`)
		if cachedQuotaHasExpiredPool(doc, account, grant, readAt.UnixMilli(), now.UnixMilli()) {
			t.Fatal("expected covered pool not to count as expired in cache check")
		}
		readings, hasExpired, err := parseUsageDetailed(doc, account, grant, now.UnixMilli())
		if err != nil {
			t.Fatalf("parseUsageDetailed failed: %v", err)
		}
		if hasExpired {
			t.Fatal("expected hasExpired=false when expired bucket is covered by active bucket for same pool")
		}
		if len(readings) != 1 || readings[0].Pool != "Gemini" {
			t.Fatalf("unexpected readings: %+v", readings)
		}
	})

	t.Run("untriggered and disabled weekly buckets are not expired", func(t *testing.T) {
		doc := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
			`{"name":"Gemini Models","description":"Gemini Neon","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":1}]},` +
			`{"name":"Legacy Pool","description":"Gemini Carbon","buckets":[{"id":"legacy-weekly","window":"weekly","remaining_fraction":0.5,"disabled":true,"reset_time":"` + expiredReset.UTC().Format(time.RFC3339Nano) + `"}]},` +
			`{"name":"Claude and GPT models","description":"Claude Opus 5.5","buckets":[{"id":"claude-weekly","window":"weekly","remaining_fraction":0.8,"reset_time":"` + validReset.UTC().Format(time.RFC3339Nano) + `"}]}` +
			`]}}}`)
		if cachedQuotaHasExpiredPool(doc, account, grant, readAt.UnixMilli(), now.UnixMilli()) {
			t.Fatal("untriggered or disabled buckets must not trigger expired cache invalidation")
		}
		readings, hasExpired, err := parseUsageDetailed(doc, account, grant, now.UnixMilli())
		if err != nil || hasExpired || len(readings) != 1 || readings[0].Pool != "Claude & GPT" {
			t.Fatalf("unexpected parseUsageDetailed result: readings=%+v hasExpired=%v err=%v", readings, hasExpired, err)
		}
	})

	t.Run("pool expires between readAt and now caught by choosePoolsDetailed", func(t *testing.T) {
		justExpired := readAt.Add(10 * time.Second) // valid at readAt, expired at now
		doc := twoPoolQuotaDocument(justExpired, validReset, 0.4, 0.8)
		if !cachedQuotaHasExpiredPool(doc, account, grant, readAt.UnixMilli(), now.UnixMilli()) {
			t.Fatal("expected cachedQuotaHasExpiredPool=true after pool crossed reset between readAt and now")
		}
		readings, parseExpired, err := parseUsageDetailed(doc, account, grant, readAt.UnixMilli())
		if err != nil || parseExpired || len(readings) != 2 {
			t.Fatalf("at readAt both pools should be valid: readings=%+v parseExpired=%v err=%v", readings, parseExpired, err)
		}
		pools, chooseExpired := choosePoolsDetailed(readings, grant, now.UnixMilli())
		if !chooseExpired {
			t.Fatal("expected chooseExpired=true when one pool expired before now")
		}
		if len(pools) != 1 || pools[0].Pool != "Claude & GPT" {
			t.Fatalf("expected only Claude & GPT selected, got %+v", pools)
		}
	})
}

func TestExpiredPoolCacheInvalidationAndPartialQuotaFastRetry(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	srv := newFallbackFamilyServer(now)
	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)

	dirs := testPaths(t)
	stubIdentity(t, account)

	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-exp-001", "response-exp-002")
	writeStep(t, cli, "conv-exp", "response-exp-001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 150000, Output: 30000, Read: 500000})
	writeStep(t, cli, "conv-exp", "response-exp-002", "claude-opus-5-5", now.Add(-8*time.Minute), tokens{Input: 100000, Output: 20000, Read: 400000})

	invite := httpSrv.URL + "#" + srv.secret + srv.permit.Code
	if _, err := dirs.join(invite, scope{CLI: true}); err != nil {
		t.Fatalf("join failed: %v", err)
	}

	// Seed a fresh (<2m) quota cache where Gemini has already passed its reset boundary.
	expiredReset := now.Add(-10 * time.Second)
	validReset := now.Add(3 * 24 * time.Hour)
	partialDoc := twoPoolQuotaDocument(expiredReset, validReset, 0.25, 0.65)
	cacheQuotaDocument(t, dirs, now.Add(-30*time.Second), partialDoc)

	var fetchCalls int
	currentDoc := partialDoc
	prevErr := usageSourceErr
	usageSourceErr = func(context.Context, paths) ([]byte, error) {
		fetchCalls++
		return currentDoc, nil
	}
	t.Cleanup(func() { usageSourceErr = prevErr })

	// 1. Sync with cached expired pool: must bypass 2m cache, call usageSourceErr,
	// upload the still-valid Claude & GPT pool, record state="quota", and schedule ~1m retry.
	beforePartial := time.Now()
	st := dirs.syncRun(true)
	if fetchCalls != 1 {
		t.Fatalf("expected expired pool in 2m cache to trigger refresh (fetchCalls=1), got %d", fetchCalls)
	}
	if st.State != "quota" {
		t.Fatalf("expected partial expired sync state=%q, got %+v", "quota", st)
	}
	if st.Sent == 0 || st.Retry != 0 || st.Pending {
		t.Fatalf("unexpected partial quota status fields: %+v", st)
	}
	nextDelay := time.UnixMilli(st.Next).Sub(beforePartial)
	if nextDelay < 45*time.Second || nextDelay > 75*time.Second {
		t.Fatalf("expected ~1m fast retry delay, got %v (st.Next=%d)", nextDelay, st.Next)
	}
	if len(srv.rawUploads) != 1 {
		t.Fatalf("expected 1 upload for valid pool, got %d", len(srv.rawUploads))
	}
	snap1 := strictServerSnapshotCheck(t, srv.rawUploads[0], srv.permit, time.Now())
	if len(snap1.Windows) != 1 || snap1.Windows[0].Pool != "Claude & GPT" {
		t.Fatalf("expected only Claude & GPT uploaded during partial expiry, got %+v", snap1.Windows)
	}

	// Verify persisted slot state reflects quota state and ~1m next schedule.
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	slotKey, slot, ok := store.slotForLogin(account)
	if !ok {
		t.Fatal("missing slot for account")
	}
	saved, _, err := dirs.loadSlotState(slotKey, slot.Legacy)
	if err != nil {
		t.Fatal(err)
	}
	if saved.LastState != "quota" || saved.Retry != 0 || saved.Pending != nil || saved.Next != st.Next {
		t.Fatalf("unexpected persisted state after partial quota sync: %+v", saved)
	}

	// 2. Upstream now returns both pools with valid future resets.
	// Because the cache written in step 1 still had an expired pool, syncRun must
	// immediately invalidate the 2m cache, report "quota" to /v1/policy, upload both pools,
	// record state="sent", and return to the normal 300s interval.
	currentDoc = twoPoolQuotaDocument(validReset, validReset, 0.95, 0.60)
	beforeFull := time.Now()
	st2 := dirs.syncRun(true)
	if fetchCalls != 2 {
		t.Fatalf("expected second sync to bypass expired cache (fetchCalls=2), got %d", fetchCalls)
	}
	if st2.State != "sent" {
		t.Fatalf("expected full valid sync state=sent, got %+v", st2)
	}
	fullDelay := time.UnixMilli(st2.Next).Sub(beforeFull)
	if fullDelay < 285*time.Second || fullDelay > 315*time.Second {
		t.Fatalf("expected normal ~300s interval after full recovery, got %v", fullDelay)
	}
	if len(srv.rawUploads) != 2 {
		t.Fatalf("expected 2nd upload after recovery, got %d", len(srv.rawUploads))
	}
	snap2 := strictServerSnapshotCheck(t, srv.rawUploads[1], srv.permit, time.Now())
	if len(snap2.Windows) != 2 {
		t.Fatalf("expected both pools uploaded after recovery, got %+v", snap2.Windows)
	}
	if len(srv.policyStates) < 2 || srv.policyStates[1] != "quota" {
		t.Fatalf("expected second /v1/policy hello to report state=quota, got %v", srv.policyStates)
	}

	// 3. When all pools are expired and server has no active fallback pools, preserve quota:no_reset.
	allExpiredDoc := twoPoolQuotaDocument(expiredReset, expiredReset, 0.1, 0.2)
	cacheQuotaDocument(t, dirs, time.Now().Add(-10*time.Second), allExpiredDoc)
	currentDoc = allExpiredDoc
	st3 := dirs.syncRun(true)
	if fetchCalls != 3 {
		t.Fatalf("expected all-expired cache to trigger refresh (fetchCalls=3), got %d", fetchCalls)
	}
	if st3.State != quotaNoReset.Error() {
		t.Fatalf("expected all-expired state=%q, got %+v", quotaNoReset.Error(), st3)
	}
	if len(srv.rawUploads) != 2 {
		t.Fatalf("expected no upload when all pools expired, got %d", len(srv.rawUploads))
	}
}

func TestPanelReadReportInvalidatesExpiredPoolCacheAndKeepsFallback(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	srv := newFallbackFamilyServer(now)
	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)

	dirs := testPaths(t)
	stubIdentity(t, account)

	invite := httpSrv.URL + "#" + srv.secret + srv.permit.Code
	if _, err := dirs.join(invite, scope{CLI: true}); err != nil {
		t.Fatalf("join failed: %v", err)
	}

	expiredReset := now.Add(-10 * time.Second)
	validReset := now.Add(3 * 24 * time.Hour)
	partialDoc := twoPoolQuotaDocument(expiredReset, validReset, 0.25, 0.65)
	cacheQuotaDocument(t, dirs, now.Add(-20*time.Second), partialDoc)

	var fetchCalls int
	var fetchErr error
	refreshedDoc := twoPoolQuotaDocument(validReset, validReset, 0.90, 0.65)
	prevErr := usageSourceErr
	usageSourceErr = func(context.Context, paths) ([]byte, error) {
		fetchCalls++
		if fetchErr != nil {
			return nil, fetchErr
		}
		return refreshedDoc, nil
	}
	t.Cleanup(func() { usageSourceErr = prevErr })

	// 1. Expired pool in 2m cache must trigger localQuota refresh in readReport.
	res := dirs.readReport(false)
	if res.Report == nil || res.ReportState != "" {
		t.Fatalf("expected panel readReport to succeed, got state=%q report=%+v", res.ReportState, res.Report)
	}
	if fetchCalls != 1 {
		t.Fatalf("expected panel readReport to refresh expired cache (fetchCalls=1), got %d", fetchCalls)
	}

	// 2. When localQuota refresh fails, readReport must still fall back cleanly to 10m cache.
	cacheQuotaDocument(t, dirs, now.Add(-20*time.Second), partialDoc)
	fetchErr = quotaExecErr
	res2 := dirs.readReport(false)
	if res2.Report == nil || res2.ReportState != "" {
		t.Fatalf("expected panel readReport to fall back cleanly on localQuota error, got state=%q", res2.ReportState)
	}
	if fetchCalls != 2 {
		t.Fatalf("expected panel readReport to attempt refresh before fallback (fetchCalls=2), got %d", fetchCalls)
	}
}
