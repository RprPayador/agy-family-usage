package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func extractInjectedPanelToken(t *testing.T, session *panelSession) string {
	t.Helper()
	res, rpcErr := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "resources/read",
		Params:  json.RawMessage(`{"uri":"` + panelURI + `"}`),
	})
	if rpcErr != nil {
		t.Fatalf("resources/read failed: %+v", rpcErr)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Contents []struct {
			Text string `json:"text"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || len(payload.Contents) != 1 {
		t.Fatalf("unexpected resources/read payload: %s", string(raw))
	}
	html := payload.Contents[0].Text
	if strings.Contains(html, panelTokenPlaceholder) {
		t.Fatal("resources/read left unreplaced panelTokenPlaceholder in HTML")
	}
	re := regexp.MustCompile(`const rawPanelToken = "([0-9a-f]{64})";`)
	m := re.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatal("failed to find injected 64-hex panelToken in resources/read HTML")
	}
	return m[1]
}

func TestPanelTokenAuthAndIsolation(t *testing.T) {
	dirs := testPaths(t)
	stubIdentity(t, account)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	// Seed local membership and state files to verify rejected leave does NOT delete them.
	now := time.Now()
	member := membership{
		Server:     "https://127.0.0.1:1",
		Scope:      scope{CLI: true},
		redemption: redemption{Permit: testPermit(now), Upload: strings.Repeat("b", 64)},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(stateFile, stateData{LastState: "sent"}); err != nil {
		t.Fatal(err)
	}

	session := newPanelSession(dirs)

	// 1. tools/list advertises panelToken parameter and destructiveHint annotations.
	toolsRes, rpcErr := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("10"),
		Method:  "tools/list",
	})
	if rpcErr != nil {
		t.Fatalf("tools/list failed: %+v", rpcErr)
	}
	toolsBytes, err := json.Marshal(toolsRes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(toolsBytes), session.panelToken) {
		t.Fatal("tools/list leaked panelToken")
	}
	var toolsList struct {
		Tools []struct {
			Name        string          `json:"name"`
			Annotations map[string]bool `json:"annotations"`
			InputSchema struct {
				Properties map[string]any `json:"properties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(toolsBytes, &toolsList); err != nil {
		t.Fatal(err)
	}
	var foundAction bool
	for _, tool := range toolsList.Tools {
		if tool.Name == "family_panel_action" {
			foundAction = true
			if !tool.Annotations["destructiveHint"] || tool.Annotations["readOnlyHint"] {
				t.Fatalf("expected destructiveHint=true and readOnlyHint=false, got %+v", tool.Annotations)
			}
			if _, ok := tool.InputSchema.Properties["panelToken"]; !ok {
				t.Fatal("family_panel_action inputSchema missing panelToken property")
			}
		}
	}
	if !foundAction {
		t.Fatal("family_panel_action not found in tools/list")
	}

	// 2. Read-only status succeeds without panelToken and never leaks panelToken.
	statusRes, rpcErr := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("11"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"status"}}`),
	})
	if rpcErr != nil {
		t.Fatalf("read-only status failed without panelToken: %+v", rpcErr)
	}
	statusBytes, _ := json.Marshal(statusRes)
	if strings.Contains(string(statusBytes), session.panelToken) {
		t.Fatal("status output leaked panelToken")
	}

	// 3. Write operations (join, leave, sync) without panelToken or with wrong panelToken are rejected.
	wrongToken := strings.Repeat("0", 64)
	if wrongToken == session.panelToken {
		wrongToken = strings.Repeat("1", 64)
	}
	writeCalls := []string{
		`{"name":"family_panel_action","arguments":{"op":"join","invite":"https://127.0.0.1:1#` + strings.Repeat("a", 80) + `"}}`,
		`{"name":"family_panel_action","arguments":{"op":"join","invite":"https://127.0.0.1:1#` + strings.Repeat("a", 80) + `","panelToken":"` + wrongToken + `"}}`,
		`{"name":"family_panel_action","arguments":{"op":"leave","consent":true}}`,
		`{"name":"family_panel_action","arguments":{"op":"leave","consent":true,"panelToken":"` + wrongToken + `"}}`,
		`{"name":"family_panel_action","arguments":{"op":"sync"}}`,
		`{"name":"family_panel_action","arguments":{"op":"sync","panelToken":"` + wrongToken + `"}}`,
		`{"name":"family_panel_action","arguments":{"op":"set-auto-upgrade","autoUpgrade":false}}`,
		`{"name":"family_panel_action","arguments":{"op":"set-auto-upgrade","autoUpgrade":false,"panelToken":"` + wrongToken + `"}}`,
		`{"name":"family_panel_action","arguments":{"op":"upgrade"}}`,
		`{"name":"family_panel_action","arguments":{"op":"upgrade","panelToken":"` + wrongToken + `"}}`,
	}
	for i, params := range writeCalls {
		res, err := session.handlePanelRPC(rpcRequest{
			JSONRPC: "2.0",
			ID:      json.RawMessage("20"),
			Method:  "tools/call",
			Params:  json.RawMessage(params),
		})
		if err == nil || res != nil {
			t.Fatalf("case %d: expected write call without valid panelToken to be rejected, got res=%+v err=%+v", i, res, err)
		}
		if err.Code != -32001 {
			t.Fatalf("case %d: expected error code -32001, got %d (%s)", i, err.Code, err.Message)
		}
		if strings.Contains(err.Message, session.panelToken) {
			t.Fatalf("case %d: error message leaked panelToken", i)
		}
	}

	// Verify rejected leave calls did NOT delete local files.
	for _, name := range []string{authorizationFile, stateFile} {
		if _, err := os.Stat(filepath.Join(dirs.data, name)); err != nil {
			t.Fatalf("expected %s to remain intact after rejected leave: %v", name, err)
		}
	}

	// 4. Token from a different session is rejected.
	otherSession := newPanelSession(dirs)
	otherToken := extractInjectedPanelToken(t, otherSession)
	if otherToken == session.panelToken {
		t.Fatal("two distinct panel sessions produced identical tokens")
	}
	if _, err := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("21"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"leave","consent":true,"panelToken":"` + otherToken + `"}}`),
	}); err == nil {
		t.Fatal("accepted panelToken from another session")
	}

	// 5. Extract valid token from resources/read and verify set-auto-upgrade, sync, and leave succeed.
	token := extractInjectedPanelToken(t, session)
	if !dirs.localAutoUpgradeEnabled() {
		t.Fatal("expected localAutoUpgradeEnabled=true before unauthorized set-auto-upgrade attempts")
	}
	setOffRes, setOffErr := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("219"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"set-auto-upgrade","autoUpgrade":false,"panelToken":"` + token + `"}}`),
	})
	if setOffErr != nil {
		t.Fatalf("authorized set-auto-upgrade(false) failed: %+v", setOffErr)
	}
	if dirs.localAutoUpgradeEnabled() {
		t.Fatal("expected localAutoUpgradeEnabled=false after authorized set-auto-upgrade(false)")
	}
	setOffBytes, _ := json.Marshal(setOffRes)
	if !strings.Contains(string(setOffBytes), `"autoUpgrade":false`) {
		t.Fatalf("expected set-auto-upgrade response to reflect autoUpgrade:false, got %s", string(setOffBytes))
	}
	if _, err := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("220"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"set-auto-upgrade","autoUpgrade":true,"panelToken":"` + token + `"}}`),
	}); err != nil {
		t.Fatalf("authorized set-auto-upgrade(true) failed: %+v", err)
	}
	if !dirs.localAutoUpgradeEnabled() {
		t.Fatal("expected localAutoUpgradeEnabled=true after re-enabling")
	}
	if _, err := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("22"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"sync","panelToken":"` + token + `"}}`),
	}); err != nil {
		t.Fatalf("authorized sync failed: %+v", err)
	}

	if _, err := session.handlePanelRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("23"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"leave","consent":true,"panelToken":"` + token + `"}}`),
	}); err != nil {
		t.Fatalf("authorized leave failed: %+v", err)
	}
	for _, name := range []string{authorizationFile, stateFile} {
		if _, err := os.Stat(filepath.Join(dirs.data, name)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted after authorized leave, err=%v", name, err)
		}
	}
}

func TestPanelJoinHistoryPassthrough(t *testing.T) {
	dirs := testPaths(t)
	stubIdentity(t, account)

	secret := strings.Repeat("a", 64)
	salt := digest(secret)
	code := proof(salt, account)[:16]
	now := time.Now()

	var mu sync.Mutex
	var historyHeaders []string

	srv, certPin := newPinnedTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/redeem":
			hdr := r.Header.Get("X-Magpie-Family-History")
			mu.Lock()
			historyHeaders = append(historyHeaders, hdr)
			mu.Unlock()
			grant := permit{
				Salt:  salt,
				Code:  code,
				From:  now.Add(-time.Hour).UnixMilli(),
				Until: now.Add(24 * time.Hour).UnixMilli(),
			}
			if hdr == "allow" {
				grant.HistoryFrom = now.Add(-7 * 24 * time.Hour).UnixMilli()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(redemption{
				Upload: strings.Repeat("f", 64),
				Permit: grant,
			})
		case "/v1/check":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	invite := srv.URL + "#" + secret + code + "." + certPin

	// Helper to run join over servePanel (full JSON-RPC stdio roundtrip).
	runJoin := func(extraJSON string) panelResult {
		t.Helper()
		session := newPanelSession(dirs)
		token := extractInjectedPanelToken(t, session)
		params := `{"name":"family_panel_action","arguments":{"op":"join","invite":"` + invite + `","panelToken":"` + token + `"` + extraJSON + `}}`
		res, rpcErr := session.handlePanelRPC(rpcRequest{
			JSONRPC: "2.0",
			ID:      json.RawMessage("30"),
			Method:  "tools/call",
			Params:  json.RawMessage(params),
		})
		if rpcErr != nil {
			t.Fatalf("join RPC failed: %+v", rpcErr)
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			StructuredContent panelResult `json:"structuredContent"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.StructuredContent
	}

	// Case 1: explicit history: false must NOT send X-Magpie-Family-History: allow.
	resFalse := runJoin(`,"history":false`)
	if resFalse.Local.State == "invite" || resFalse.Local.State == "denied" {
		t.Fatalf("join with history:false failed unexpectedly: %+v", resFalse.Local)
	}
	if resFalse.Local.HistoryFrom != 0 {
		t.Fatalf("expected HistoryFrom=0 when history:false, got %d", resFalse.Local.HistoryFrom)
	}

	// Case 2: omitted history must default to true and send X-Magpie-Family-History: allow.
	resDefault := runJoin(``)
	if resDefault.Local.State == "invite" || resDefault.Local.State == "denied" {
		t.Fatalf("join with omitted history failed unexpectedly: %+v", resDefault.Local)
	}
	if resDefault.Local.HistoryFrom == 0 {
		t.Fatalf("expected non-zero HistoryFrom when history is omitted (default true), got 0")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(historyHeaders) != 2 {
		t.Fatalf("expected 2 /v1/redeem calls, got %d", len(historyHeaders))
	}
	if historyHeaders[0] != "" {
		t.Fatalf("expected empty X-Magpie-Family-History for history:false, got %q", historyHeaders[0])
	}
	if historyHeaders[1] != "allow" {
		t.Fatalf("expected X-Magpie-Family-History=allow when history omitted, got %q", historyHeaders[1])
	}
}

func TestServePanelSessionRoundtrip(t *testing.T) {
	dirs := testPaths(t)
	var out bytes.Buffer
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"family_panel_action","arguments":{"op":"leave","consent":true}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"family_panel_action","arguments":{"op":"status"}}}`,
	}, "\n") + "\n"
	servePanel(dirs, strings.NewReader(input), &out)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses, got %d: %s", len(lines), out.String())
	}
	var first, second rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Error == nil || first.Error.Code != -32001 {
		t.Fatalf("expected -32001 error for unauthenticated leave, got %+v", first)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second.Error != nil {
		t.Fatalf("expected status to succeed without token, got %+v", second.Error)
	}
}

func TestPanelReportOnceSendsEarlyResetHeaderAndDecodesFields(t *testing.T) {
	now := time.Now().UnixMilli()
	cycleStart := now - int64(48*time.Hour/time.Millisecond)
	earlyAt := now - int64(8*time.Hour/time.Millisecond)
	resetAt := cycleStart + int64(168*time.Hour/time.Millisecond)

	var gotEarlyReset, gotEstimateMeta, gotMetrics, gotLimits, gotPresence string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/check" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotEarlyReset = r.Header.Get(hdrEarlyReset)
		gotEstimateMeta = r.Header.Get(hdrEstimateMeta)
		gotMetrics = r.Header.Get("X-Magpie-Family-Metrics")
		gotLimits = r.Header.Get("X-Magpie-Family-Limits")
		gotPresence = r.Header.Get(hdrPresence)
		w.Header().Set("Content-Type", reportMediaType)
		_ = json.NewEncoder(w).Encode(familyReport{
			Group:         "PanelEarlyReset",
			Now:           now,
			UploadAllowed: true,
			Pools: []memberPool{{
				Name:            "Gemini",
				Start:           earlyAt,
				CycleStart:      cycleStart,
				Read:            now - 1000,
				Reset:           resetAt,
				EarlyResetCount: 1,
				EarlyResetAt:    earlyAt,
				EarlyResets:     []int64{earlyAt},
			}},
			Members: []memberRow{{
				Name: "小林",
				You:  true,
				Usage: []memberUse{{
					Pool:                    "Gemini",
					At:                      now - 1000,
					PreReset:                &amount{Input: 5, Output: 7, Cache: 1},
					PreResetTokens:          2_500_000,
					PreResetEstimatedTokens: true,
					CycleTimeline:           []memberPoint{{At: cycleStart + 60_000, USD: 13}},
					amount:                  amount{Input: 1, Output: 2, Cache: 0.5},
				}},
			}},
		})
	}))
	defer server.Close()

	member := membership{
		Server: server.URL,
		redemption: redemption{
			Upload: strings.Repeat("c", 64),
		},
	}
	report, err := member.panelReportOnce(t.Context())
	if err != nil {
		t.Fatalf("panelReportOnce failed: %v", err)
	}
	if gotEarlyReset != "1" || gotEstimateMeta != "1" || gotMetrics != "1" || gotLimits != "1" || gotPresence != "1" {
		t.Fatalf("unexpected headers: earlyReset=%q estimateMeta=%q metrics=%q limits=%q presence=%q",
			gotEarlyReset, gotEstimateMeta, gotMetrics, gotLimits, gotPresence)
	}
	if report.Pools[0].CycleStart != cycleStart || report.Pools[0].EarlyResetCount != 1 || report.Pools[0].EarlyResetAt != earlyAt {
		t.Fatalf("unexpected pool early-reset fields: %+v", report.Pools[0])
	}
	u := report.Members[0].Usage[0]
	if u.PreReset == nil || u.PreResetTokens != 2_500_000 || !u.PreResetEstimatedTokens || len(u.CycleTimeline) != 1 {
		t.Fatalf("unexpected memberUse early-reset fields: %+v", u)
	}
}
