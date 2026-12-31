package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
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

const account = "a@example.invalid"

// TestProtocolParity keeps the copied protocol in lockstep with the downstream
// Magpie family plugin copy when available. Set MAGPIE_FAMILY_USAGE_DIR to
// point at magpie-plus/community-plugins/family-usage explicitly.
func TestProtocolParity(t *testing.T) {
	ours, err := os.ReadFile("protocol.go")
	if err != nil {
		t.Fatal(err)
	}
	envDir := strings.TrimSpace(os.Getenv("MAGPIE_FAMILY_USAGE_DIR"))
	target := filepath.Join("..", "family-usage", "protocol.go")
	if envDir != "" {
		target = filepath.Join(envDir, "protocol.go")
	}
	theirs, err := os.ReadFile(target)
	if err != nil {
		if envDir != "" {
			t.Fatalf("MAGPIE_FAMILY_USAGE_DIR=%q: failed to read %s: %v", envDir, target, err)
		}
		t.Skipf("standalone repo: %s unavailable (%v); set MAGPIE_FAMILY_USAGE_DIR to verify parity against magpie-plus/community-plugins/family-usage", target, err)
	}
	if !bytes.Equal(ours, theirs) {
		t.Fatalf("protocol.go drifted from %s", target)
	}
}

func testPermit(now time.Time) permit {
	salt := digest(strings.Repeat("a", 64))
	return permit{Salt: salt, Code: proof(salt, account)[:16], From: now.Add(-time.Hour).UnixMilli(), Until: now.Add(time.Hour).UnixMilli()}
}

func testPaths(t *testing.T) paths {
	t.Helper()
	t.Setenv("ORCA_USER_DATA_PATH", "")
	t.Setenv("ORCA_DEV_USER_DATA_PATH", "")
	t.Setenv("T3CODE_HOME", "")
	t.Setenv("PATH", "")
	home := t.TempDir()
	return paths{
		home:    home,
		roaming: t.TempDir(),
		local:   t.TempDir(),
		data:    t.TempDir(),
		cache:   t.TempDir(),
		config:  t.TempDir(),
	}
}

func stubIdentity(t *testing.T, login string) {
	t.Helper()
	previous := identitySource
	identitySource = func() string { return login }
	t.Cleanup(func() { identitySource = previous })
}

func field(num int, raw []byte) []byte {
	tag := binary.AppendUvarint(nil, uint64(num<<3|2))
	return append(binary.AppendUvarint(tag, uint64(len(raw))), raw...)
}

func varintField(num int, value uint64) []byte {
	tag := binary.AppendUvarint(nil, uint64(num<<3))
	return binary.AppendUvarint(tag, value)
}

func writeStep(t *testing.T, appDir, conversation, responseID, model string, at time.Time, counts tokens) {
	t.Helper()
	folder := filepath.Join(appDir, "conversations")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(folder, conversation+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE IF NOT EXISTS steps(idx INTEGER PRIMARY KEY, metadata BLOB)")
	exec("CREATE TABLE IF NOT EXISTS gen_metadata(idx INTEGER PRIMARY KEY, data BLOB)")
	var generator int
	if err := db.QueryRow("SELECT COALESCE(MAX(idx),-1)+1 FROM gen_metadata").Scan(&generator); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO gen_metadata(idx,data) VALUES(?,?)", generator, field(1, field(19, []byte(model))))
	meta := varintField(2, uint64(counts.Input))
	meta = append(meta, varintField(3, uint64(counts.Output))...)
	meta = append(meta, varintField(4, uint64(counts.Write))...)
	meta = append(meta, varintField(5, uint64(counts.Read))...)
	meta = append(meta, field(11, []byte(responseID))...)
	seconds := func(stamp time.Time) []byte {
		return varintField(1, uint64(stamp.Unix()))
	}
	raw := field(1, seconds(at))
	raw = append(raw, field(8, seconds(at.Add(time.Second)))...)
	raw = append(raw, field(9, meta)...)
	location := varintField(2, 1)
	if generator != 0 {
		location = append(location, varintField(3, uint64(generator))...)
	}
	raw = append(raw, field(20, location)...)
	exec("INSERT INTO steps(metadata) VALUES(?)", raw)
	exec("INSERT INTO steps(metadata) VALUES(?)", raw)
}

func writeLog(t *testing.T, appDir, login string, responseIDs ...string) {
	t.Helper()
	folder := filepath.Join(appDir, "log")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	text := "I1218 09:05:20.275008       1 server_oauth.go:215] applyAuthResult: email=" + login + ", authMethod=consumer, quotaProject=\r\n"
	for _, responseID := range responseIDs {
		text += "I1218 09:05:22.330498    1855 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: trace-id ResponseID: " + responseID + "\r\n"
	}
	if err := os.WriteFile(filepath.Join(folder, "acp-server-20261218_090522-7340.log"), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func quotaDocument(now time.Time) []byte {
	reset := now.Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)
	return []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon, Gemini Helium, Gemini Hydrogen, Orchestrator (Neon), Orchestrator (Carbon)","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.5,"reset_time":"` + reset + `"}]},{"name":"Claude and GPT models","description":"Models within this group: Claude Opus 5.5, Claude Sonnet 5.5","buckets":[{"id":"3p-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":1}]}]}}}`)
}

func cacheQuota(t *testing.T, dirs paths, now time.Time) {
	t.Helper()
	cacheQuotaDocument(t, dirs, now, quotaDocument(now))
}

func cacheQuotaDocument(t *testing.T, dirs paths, now time.Time, document []byte) {
	t.Helper()
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		t.Fatal(err)
	}
	cached := quotaCache{At: now.UnixMilli(), Raw: string(document), Binding: member.localBinding(account)}
	if err := dirs.save(quotaCacheFile, cached); err != nil {
		t.Fatal(err)
	}
}

func TestAppDataDir(t *testing.T) {
	home := t.TempDir()
	valid := filepath.Join(home, ".gemini", "antigravity-cli", "brain", "conv-1", ".system_generated", "logs", "transcript.jsonl")
	want := filepath.Join(home, ".gemini", "antigravity-cli")
	if got := appDataDir(valid, home); got != want {
		t.Fatalf("unexpected app data dir %q (want %q)", got, want)
	}
	tilded := `~/.gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl`
	if got := appDataDir(tilded, home); got == "" || !strings.HasSuffix(strings.ToLower(got), "antigravity") {
		t.Fatalf("tilde transcript path rejected: %q", got)
	}
	for _, bad := range []string{
		"",
		filepath.Join(filepath.Dir(home), "elsewhere", "brain", "conv", ".system_generated", "logs", "transcript.jsonl"),
		filepath.Join(home, "elsewhere", "brain", "conv", ".system_generated", "logs", "transcript.jsonl"),
		filepath.Join(home, ".gemini", "antigravity", "brain", "conv", "logs", "transcript.jsonl"),
	} {
		if got := appDataDir(bad, home); got != "" {
			t.Fatalf("accepted %q as %q", bad, got)
		}
	}

	t.Run("windows_drive_paths", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows drive-letter backslash path assertions require runtime.GOOS == windows")
		}
		winHome := `C:\Users\tester`
		winValid := `C:\Users\tester\.gemini\antigravity-cli\brain\conv-1\.system_generated\logs\transcript.jsonl`
		if got := appDataDir(winValid, winHome); got != `C:\Users\tester\.gemini\antigravity-cli` {
			t.Fatalf("unexpected app data dir %q", got)
		}
		if got := appDataDir(tilded, winHome); got == "" || !strings.HasSuffix(strings.ToLower(got), "antigravity") {
			t.Fatalf("tilde transcript path rejected: %q", got)
		}
		for _, bad := range []string{"", `C:\Windows\brain\conv\\.system_generated\logs\transcript.jsonl`, `C:\Users\tester\elsewhere\brain\conv\.system_generated\logs\transcript.jsonl`, `C:\Users\tester\.gemini\antigravity\brain\conv\logs\transcript.jsonl`} {
			if got := appDataDir(bad, winHome); got != "" {
				t.Fatalf("accepted %q as %q", bad, got)
			}
		}
	})
}

func TestResponseEvidenceAndDedupe(t *testing.T) {
	dirs := testPaths(t)
	now := time.Now()
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-logged")
	writeStep(t, cli, "conv-1", "response-logged", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 30000, Read: 1000000})
	writeStep(t, cli, "conv-1", "response-anchored", "gemini-4-carbon-d", now.Add(-9*time.Minute), tokens{Input: 100000, Output: 10000})
	writeStep(t, cli, "conv-unanchored", "response-orphan", "gemini-4-neon-d", now.Add(-8*time.Minute), tokens{Input: 500000, Output: 10000})
	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	at := now.Add(-8 * time.Minute).Truncate(time.Second)
	const desktopID = "response-desktop"
	writeStep(t, desktop, "desktop", desktopID, "gemini-4-neon-d", at, tokens{Input: 3000, Output: 100})
	key := digest(desktopID)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	book := anchorBook{Login: anchorBinding(account), Proofs: map[string]desktopProof{key: {
		Owner: digest(key + account), From: at.Add(-time.Second).UnixNano(), At: at.Add(200 * time.Millisecond).UnixNano(), Until: at.Add(2 * time.Second).UnixNano(),
	}}}
	calls, skips := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, account, book, now.Add(-time.Hour), now)
	if len(calls) != 2 {
		direct, _, directErr := steps(t.Context(), filepath.Join(cli, "conversations", "conv-1.db"), now.Add(-time.Hour), now, func(call) bool { return true })
		t.Fatalf("expected 2 verified calls, got %d (%+v) skips=%v direct=%d directErr=%v cliDirs=%v", len(calls), calls, skips, len(direct), directErr, dirs.cliDirs())
	}
	if _, ok := calls["response-logged"]; !ok {
		t.Fatal("log-verified call missing")
	}
	if _, ok := calls[desktopID]; !ok {
		t.Fatal("desktop response with matching login evidence missing")
	}
	if _, ok := calls["response-anchored"]; ok {
		t.Fatal("another call in the same conversation cannot inherit ownership")
	}
	if _, ok := calls["response-orphan"]; ok {
		t.Fatal("unanchored conversation was accepted")
	}
	if skips["unverified-conversation"] == 0 {
		t.Fatal("skip reason not recorded")
	}
	// A different signed-in account must not reuse the anchors.
	other, _ := dirs.evidence(t.Context(), scope{CLI: true, Desktop: true}, "b@example.invalid", book, now.Add(-time.Hour), now)
	if len(other) != 0 {
		t.Fatalf("anchors leaked across accounts: %+v", other)
	}
}

func TestCollectBuildsServerValidSnapshot(t *testing.T) {
	dirs := testPaths(t)
	stubIdentity(t, account)
	now := time.Now().Truncate(time.Millisecond)
	grant := testPermit(now)
	member := membership{Server: "https://example.invalid", Scope: scope{CLI: true}, redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)}}
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-00001", "response-00002", "response-00003")
	writeStep(t, cli, "conv-1", "response-00001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 30000, Read: 1000000})
	writeStep(t, cli, "conv-1", "response-00002", "gemini-4-helium", now.Add(-9*time.Minute), tokens{Input: 100000, Output: 10000, Read: 1000000})
	writeStep(t, cli, "conv-1", "response-00003", "gemini-helium", now.Add(-8*time.Minute), tokens{Input: 100000, Output: 10000, Read: 1000000})
	writeStep(t, cli, "conv-1", "response-old-01", "gemini-4-neon-d", now.Add(-2*time.Hour), tokens{Input: 100000, Output: 10000})
	book := &bookFile{Pools: map[string][]bookWindow{}}
	readings := parseUsage(quotaDocument(now), account, grant, now.UnixMilli())
	pools := choosePools(readings, grant, now.UnixMilli())
	if len(pools) != 1 || pools[0].Pool != "Gemini" || math.Abs(pools[0].Used-50) > 1e-6 {
		t.Fatalf("unexpected pools: %+v", pools)
	}
	calls, _ := dirs.evidence(t.Context(), member.Scope, account, dirs.loadAnchors(), time.UnixMilli(grant.From), now)
	report, _, err := dirs.collect(member, account, pools, calls, book, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Windows) != 1 {
		t.Fatalf("missing window: %+v", report)
	}
	line := report.Windows[0]
	if line.Pool != "Gemini" || line.Used != 50 || !line.Incomplete || line.Last == 0 {
		t.Fatalf("unexpected window: %+v", line)
	}
	if math.Abs(line.Input-0.60) > 1e-9 || math.Abs(line.Output-0.60) > 1e-9 ||
		math.Abs(line.Cache-0.30) > 1e-9 || line.Unpriced != 0 {
		t.Fatalf("expected Neon and both Helium names to be priced in the weekly snapshot: %+v", line)
	}
	if len(line.Models) != 2 || line.Models[0].Model == "" || line.Models[1].Model == "" {
		t.Fatalf("model breakdown missing from weekly snapshot: %+v", line.Models)
	}
	if !snapshotValid(report) || !grant.accepts(report) {
		t.Fatalf("server rules reject our snapshot: %+v", report)
	}
	raw, _ := json.Marshal(report)
	for _, forbidden := range []string{"@", "response-", "token"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload leaks %q", forbidden)
		}
	}
}

func TestClosedWindowRescanDoesNotCountSavedUsageTwice(t *testing.T) {
	dirs := testPaths(t)
	now := time.Now().Truncate(time.Millisecond)
	reset := now.Add(time.Hour).UnixMilli()
	closedEnd := reset - week
	closedStart := closedEnd - week
	grant := testPermit(now)
	grant.From = closedStart - 1
	member := membership{redemption: redemption{Permit: grant, Upload: strings.Repeat("e", 64)}}
	prior := call{Model: "gemini-4-neon-d", At: time.UnixMilli(closedEnd).Add(-time.Hour), tokens: tokens{Input: 100000, Output: 10000}}
	pools := []reading{{Pool: "Gemini", Read: now.UnixMilli(), Reset: reset, Used: 10, Models: []string{familyID(prior.Model)}}}
	var saved amount
	saved.add(prior, loadPrices(dirs.cache))
	if saved.total() <= 0 {
		t.Fatal("fixture must have a priced call")
	}
	book := dirs.loadBook(member)
	book.Pools["Gemini"] = []bookWindow{{Start: closedStart, End: closedEnd, amount: saved}}
	dirs.saveBook(book)

	calls := map[string]call{"first": prior}
	for _, expected := range []float64{saved.total(), 2 * saved.total()} {
		report, _, err := dirs.collect(member, account, pools, calls, dirs.loadBook(member), now)
		if err != nil {
			t.Fatal(err)
		}
		if !snapshotValid(report) || !grant.accepts(report) || len(report.Windows) != 1 || len(report.Windows[0].Previous) != 1 {
			t.Fatalf("invalid closed snapshot: %+v", report)
		}
		if actual := report.Windows[0].Previous[0].total(); math.Abs(actual-expected) > 1e-9 {
			t.Fatalf("closed spend: got %v, want %v", actual, expected)
		}
		book.update(report)
		dirs.saveBook(book)
		calls["second"] = prior
	}

	member.Upload = strings.Repeat("f", 64)
	if len(dirs.loadBook(member).Pools) != 0 {
		t.Fatal("a different authorization must not inherit the prior snapshots")
	}
}

// snapshotValid and permit.accepts mirror internal/family/report.go and
// invite.go so tests fail if this plugin sends anything the family server
// would refuse.
func snapshotValid(snap snapshot) bool {
	if snap.Basis != basis || snap.At <= 0 || len(snap.Windows) > 32 || snap.Windows == nil {
		return false
	}
	seen := map[string]bool{}
	for _, window := range snap.Windows {
		start := window.Reset - week
		if !validPool(window.Pool) || seen[window.Pool] || len(window.Codes) == 0 || len(window.Codes) > 64 {
			return false
		}
		for _, code := range window.Codes {
			if !isHex(code, 16) {
				return false
			}
		}
		if window.Read <= 0 || window.Read > snap.At || window.Read < start || window.Read >= window.Reset ||
			window.Used < 0 || window.Used > 100 || !amountValid(window.amount) || window.Last > snap.At || window.Last >= window.Reset ||
			(window.Last != 0 && window.Last < start) || (window.Last == 0 && (window.total() > 0 || window.Unpriced > 0)) ||
			(window.Last <= window.Read && window.total()-window.AtRead > 1e-7) || window.AtRead < 0 || window.AtRead > window.total()+1e-7 ||
			len(window.Previous) > 4 {
			return false
		}
		seen[window.Pool] = true
		for _, previous := range window.Previous {
			if previous.Start <= 0 || previous.Start >= previous.End || previous.End > start || previous.End-previous.Start > week || !amountValid(previous.amount) {
				return false
			}
			start = previous.Start
		}
	}
	return true
}

func validPool(name string) bool {
	switch name {
	case "Gemini", "Claude & GPT", "Claude", "GPT":
		return true
	}
	return isHex(name, 16)
}

func amountValid(bill amount) bool {
	return bill.Unpriced >= 0 && bill.Unpriced <= 1e8 && min(bill.Input, bill.Output, bill.Cache) >= 0 && bill.total() <= 1e8
}

func (grant permit) accepts(snap snapshot) bool {
	if snap.At < grant.From || snap.At >= grant.Until {
		return false
	}
	for _, window := range snap.Windows {
		if len(window.Codes) != 1 || window.Codes[0] != grant.Code || window.Read < grant.From ||
			window.Last != 0 && window.Last < grant.From || window.Reset-week < grant.From && !window.Incomplete {
			return false
		}
		for _, past := range window.Previous {
			if past.Start < grant.From {
				return false
			}
		}
	}
	return true
}

// fakeFamily is a local stand-in for internal/family that enforces the same
// snapshot and permit rules and keeps one cumulative sample per member.
type fakeFamily struct {
	mu            sync.Mutex
	secret        string
	upload        string
	permit        permit
	uploads       []snapshot
	policyHellos  []clientHello
	fail          bool
	usageStatus   int
	dropUsage     bool
	usageRequests int
	revoked       bool
	sample        map[string]sample
}

type sample struct {
	at     int64
	window window
}

func newFakeFamily(now time.Time) *fakeFamily {
	return &fakeFamily{
		secret: strings.Repeat("a", 64),
		upload: strings.Repeat("b", 64),
		permit: testPermit(now),
		sample: map[string]sample{},
	}
}

func (family *fakeFamily) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	family.mu.Lock()
	defer family.mu.Unlock()
	if family.revoked {
		rw.WriteHeader(http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	switch req.URL.Path {
	case "/v1/redeem":
		if token != proof(family.secret, account) {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(rw).Encode(redemption{Permit: family.permit, Upload: family.upload})
	case "/v1/policy":
		if token != family.upload {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 8192))
		var hello clientHello
		if !strict(body, &hello) {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		family.policyHellos = append(family.policyHellos, hello)
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(clientPolicy{IntervalSeconds: 300, UploadAllowed: true})
	case "/v1/check":
		if token != family.upload || req.ContentLength != 0 || req.URL.RawQuery != "" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		if req.Header.Get("Accept") == reportMediaType {
			report := familyReport{Group: "Group", UploadAllowed: true, Now: time.Now().UnixMilli(), Members: []memberRow{{Name: "Other"}, {Name: "Alice", You: true}}}
			if len(family.uploads) > 0 {
				latest := family.uploads[len(family.uploads)-1]
				for _, line := range latest.Windows {
					report.Pools = append(report.Pools, memberPool{Name: line.Pool, Read: line.Read, Reset: line.Reset, Used: &line.Used})
					report.Members[1].Usage = append(report.Members[1].Usage, memberUse{Pool: line.Pool, At: latest.At, amount: line.amount})
				}
			}
			rw.Header().Set("Content-Type", reportMediaType)
			if (req.Header.Get("X-Magpie-Family-Limits") == "1" || req.Header.Get("X-Magpie-Family-Metrics") == "1") && len(report.Pools) > 0 {
				pool := report.Pools[0]
				report.Limits = map[string]memberLimit{
					pool.Name: {Reset: pool.Reset, CapacityX: 20},
				}
			}
			json.NewEncoder(rw).Encode(report)
			return
		}
		json.NewEncoder(rw).Encode(family.permit)
	case "/v1/usage":
		if token != family.upload {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		family.usageRequests++
		if family.dropUsage {
			if hj, ok := rw.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if family.usageStatus != 0 {
			rw.WriteHeader(family.usageStatus)
			return
		}
		if family.fail {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 258<<10))
		var snap snapshot
		if !strict(body, &snap) || !snapshotValid(snap) || !family.permit.accepts(snap) {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		family.uploads = append(family.uploads, snap)
		for _, window := range snap.Windows {
			before, exists := family.sample[account]
			if !exists {
				family.sample[account] = sample{at: snap.At, window: window}
				continue
			}
			if snap.At <= before.at && window.Reset >= before.window.Reset {
				continue
			}
			if window.Read < before.window.Read || window.Reset != before.window.Reset {
				continue
			}
			if window.total() < before.window.total() {
				window = before.window
			}
			family.sample[account] = sample{at: snap.At, window: window}
		}
		rw.WriteHeader(http.StatusNoContent)
	default:
		rw.WriteHeader(http.StatusForbidden)
	}
}

func TestSyncLifecycle(t *testing.T) {
	now := time.Now()
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()
	dirs := testPaths(t)
	stubIdentity(t, account)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-00001")
	writeStep(t, cli, "conv-1", "response-00001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 30000, Read: 1000000})
	invite := server.URL + "#" + family.secret + family.permit.Code
	st, err := dirs.join(invite, scope{CLI: true})
	if err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)
	if st := dirs.syncRun(false); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("first sync failed: %+v uploads=%d", st, len(family.uploads))
	}
	if st := dirs.syncRun(false); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("sync ran before it was due: %+v uploads=%d", st, len(family.uploads))
	}
	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 2 {
		t.Fatalf("forced sync failed: %+v uploads=%d", st, len(family.uploads))
	}
	if math.Abs(family.sample[account].window.total()-family.uploads[0].Windows[0].total()) > 1e-9 || family.sample[account].window.total() <= 0 {
		t.Fatalf("member ledger changed on duplicate upload: %+v", family.sample[account].window)
	}
	// Offline: snapshot is queued and retried with backoff.
	family.fail = true
	if st := dirs.syncRun(true); st.State != "offline" || !st.Pending || st.Retry != 15000 {
		t.Fatalf("offline did not queue: %+v", st)
	}
	if st := dirs.syncRun(true); st.State != "offline" || st.Retry != 30000 {
		t.Fatalf("backoff did not double: %+v", st)
	}
	family.fail = false
	if st := dirs.syncRun(true); st.State != "sent" || st.Pending || len(family.uploads) != 3 {
		t.Fatalf("pending snapshot was not flushed: %+v uploads=%d", st, len(family.uploads))
	}
	// Revoked on the server: local authorization must be wiped.
	family.revoked = true
	if st := dirs.syncRun(true); st.State != "denied" {
		t.Fatalf("revocation not honoured: %+v", st)
	}
	for _, name := range []string{authorizationFile, stateFile, anchorFile, historyFile, quotaCacheFile, personalFile} {
		if _, err := os.Stat(filepath.Join(dirs.data, name)); !os.IsNotExist(err) {
			t.Fatalf("revocation left %s behind", name)
		}
	}
}

func TestIdentitySwitchAndStop(t *testing.T) {
	now := time.Now()
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	defer server.Close()
	dirs := testPaths(t)
	stubIdentity(t, account)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-00001")
	writeStep(t, cli, "conv-1", "response-00001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 30000, Read: 1000000})
	invite := server.URL + "#" + family.secret + family.permit.Code
	if _, err := dirs.join(invite, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	cacheQuota(t, dirs, now)
	identitySource = func() string { return "b@example.invalid" }
	if st := dirs.syncRun(true); st.State != "identity" || len(family.uploads) != 0 {
		t.Fatalf("wrong account uploaded: %+v", st)
	}
	identitySource = func() string { return account }
	if st := dirs.syncRun(true); st.State != "sent" {
		t.Fatalf("restored account failed: %+v", st)
	}
	if st := dirs.stopWithConsent(false); st.State != "invite" {
		t.Fatalf("stop without consent accepted: %+v", st)
	}
	if st := dirs.stopWithConsent(true); st.State != "off" {
		t.Fatalf("stop failed: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); !os.IsNotExist(err) {
		t.Fatal("stop left authorization")
	}
}

func TestPinnedLeafAndRedirect(t *testing.T) {
	var client http.Client
	_ = client
	member := membership{Server: "https://example.invalid", Cert: "bad", redemption: redemption{Upload: strings.Repeat("a", 64)}}
	if _, err := member.transport(); err == nil {
		t.Fatal("bad pin accepted")
	}
	member.Cert = ""
	for _, bad := range []string{"http://example.invalid", "https://one.invalid@two.invalid", "https://example.invalid/path"} {
		member.Server = bad
		if _, err := member.transport(); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestLogIDsLongLineAndRepeatedSameEmail(t *testing.T) {
	dir := t.TempDir()
	longPayload := strings.Repeat("x", 200<<10) // >128 KiB single line
	authLine := "I1222 09:05:20.275008       1 server_oauth.go:215] applyAuthResult: email=" + account + ", authMethod=consumer, quotaProject=\r\n"
	resp1 := "I1222 09:05:22.330498    1855 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: resp-long-line-00001\r\n"
	resp2 := "I1222 09:15:22.330498    1855 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t2 ResponseID: resp-repeat-auth-002\r\n"

	goodLog := filepath.Join(dir, "good.log")
	content := authLine + "I1222 09:05:21.000000 1 dump.go:1] " + longPayload + "\r\n" + resp1 + authLine + resp2
	if err := os.WriteFile(goodLog, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	ids, ok := logIDs(goodLog, account)
	if !ok || len(ids) != 2 || ids[0] != "resp-long-line-00001" || ids[1] != "resp-repeat-auth-002" {
		t.Fatalf("expected long-line & repeated same-email log to succeed, got ok=%v ids=%v", ok, ids)
	}

	// Fail closed on foreign email, non-consumer authMethod, or non-empty quotaProject.
	badAuths := []string{
		"I1222 09:10:00.000000 1 server_oauth.go:215] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n",
		"I1222 09:10:00.000000 1 server_oauth.go:215] applyAuthResult: email=" + account + ", authMethod=api_key, quotaProject=\r\n",
		"I1222 09:10:00.000000 1 server_oauth.go:215] applyAuthResult: email=" + account + ", authMethod=consumer, quotaProject=my-proj\r\n",
	}
	for i, bad := range badAuths {
		p := filepath.Join(dir, "bad-"+string(rune('0'+i))+".log")
		if err := os.WriteFile(p, []byte(authLine+resp1+bad+resp2), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := logIDs(p, account); ok {
			t.Fatalf("case %d: expected logIDs to fail closed for %q", i, bad)
		}
	}
}

func TestStepsCheckpointedZeroByteWALWithFreshShmOrWalModTime(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	since := now.Add(-30 * time.Minute)
	oldMod := since.Add(-2 * time.Hour)
	callAt := now.Add(-10 * time.Minute)

	for _, freshSidecar := range []string{"-wal", "-shm"} {
		t.Run("fresh"+freshSidecar, func(t *testing.T) {
			appDir := t.TempDir()
			writeStep(t, appDir, "conv-wal", "resp-wal-fresh-00001", "gemini-4-neon-d", callAt, tokens{Input: 10000, Output: 2000})
			dbPath := filepath.Join(appDir, "conversations", "conv-wal.db")
			walPath := dbPath + "-wal"
			shmPath := dbPath + "-shm"
			// Create 0-byte checkpointed WAL + SHM, and backdate main .db ModTime < since.
			if err := os.WriteFile(walPath, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(shmPath, make([]byte, 32), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(dbPath, oldMod, oldMod); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(walPath, oldMod, oldMod); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(shmPath, oldMod, oldMod); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(dbPath+freshSidecar, now, now); err != nil {
				t.Fatal(err)
			}
			got, missingMeta, err := steps(t.Context(), dbPath, since, now, func(call) bool { return true })
			if err != nil || missingMeta != 0 || len(got) != 1 || got[0].ID != "resp-wal-fresh-00001" {
				t.Fatalf("expected steps() to read checkpointed .db with fresh %s, got=%+v missingMeta=%d err=%v", freshSidecar, got, missingMeta, err)
			}
		})
	}
}

func TestT3CodeCLIDirsDiscoveryAndEvidence(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	// Default ~/.t3/userdata/providers/antigravity/<profile>/antigravity-acp
	t3Default := filepath.Join(dirs.home, ".t3", "userdata", "providers", "antigravity", "profile-1", "antigravity-acp")
	writeLog(t, t3Default, account, "resp-t3-default-0001")
	writeStep(t, t3Default, "conv-t3-1", "resp-t3-default-0001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 20000, Output: 5000})

	// Custom $T3CODE_HOME/dev/providers/antigravity/<profile>/antigravity-acp
	customHome := t.TempDir()
	t.Setenv("T3CODE_HOME", customHome)
	t3Dev := filepath.Join(customHome, "dev", "providers", "antigravity", "profile-dev", "antigravity-acp")
	writeLog(t, t3Dev, account, "resp-t3-custom-00002")
	writeStep(t, t3Dev, "conv-t3-2", "resp-t3-custom-00002", "gemini-4-carbon-d", now.Add(-8*time.Minute), tokens{Input: 15000, Output: 4000})

	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if len(calls) != 2 {
		t.Fatalf("expected 2 T3 Code calls, got %d (%+v) skips=%v cliDirs=%v", len(calls), calls, skips, dirs.cliDirs())
	}
	if _, ok := calls["resp-t3-default-0001"]; !ok {
		t.Fatalf("missing ~/.t3 call: %+v", calls)
	}
	if _, ok := calls["resp-t3-custom-00002"]; !ok {
		t.Fatalf("missing T3CODE_HOME dev call: %+v", calls)
	}
}

func TestEstimateMetaHeaderAndReportRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	uploadToken := strings.Repeat("b", 64)
	grant := testPermit(now)

	var mu sync.Mutex
	seenEstimateMeta := map[string][]string{}
	seenEarlyReset := map[string][]string{}
	seenDevices := map[string][]string{}
	seenLimits := map[string][]string{}
	seenPresence := map[string][]string{}
	includeMeta := true

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		mu.Lock()
		key := req.URL.Path
		if req.URL.Path == "/v1/check" && req.Header.Get("Accept") == reportMediaType {
			key = "/v1/check:report"
		}
		seenEstimateMeta[key] = append(seenEstimateMeta[key], req.Header.Get(hdrEstimateMeta))
		seenEarlyReset[key] = append(seenEarlyReset[key], req.Header.Get(hdrEarlyReset))
		seenDevices[key] = append(seenDevices[key], req.Header.Get("X-Magpie-Family-Devices"))
		seenLimits[key] = append(seenLimits[key], req.Header.Get("X-Magpie-Family-Limits"))
		seenPresence[key] = append(seenPresence[key], req.Header.Get(hdrPresence))
		withMeta := includeMeta
		mu.Unlock()

		switch req.URL.Path {
		case "/v1/usage":
			rw.WriteHeader(http.StatusNoContent)
		case "/v1/check":
			if req.Header.Get("Accept") == reportMediaType {
				used := 18.5
				pool := map[string]any{
					"name":     "Gemini",
					"read":     now.Add(-time.Minute).UnixMilli(),
					"reset":    reset,
					"used":     used,
					"estimate": 2116.5,
					"reason":   "recovered",
				}
				if withMeta {
					pool["estimateBasis"] = "recovered"
					pool["estimateBias"] = "low"
					pool["estimateNote"] = "可能偏低 · 额度回升"
				}
				payload := map[string]any{
					"group":         "TestGroup",
					"now":           now.UnixMilli(),
					"uploadAllowed": true,
					"pools":         []any{pool},
					"members": []any{
						map[string]any{
							"name": "Alice",
							"you":  true,
							"usage": []any{
								map[string]any{
									"pool":   "Gemini",
									"at":     now.UnixMilli(),
									"input":  150.0,
									"output": 200.0,
									"cache":  41.55,
								},
							},
						},
					},
				}
				rw.Header().Set("Content-Type", reportMediaType)
				_ = json.NewEncoder(rw).Encode(payload)
				return
			}
			_ = json.NewEncoder(rw).Encode(grant)
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	member := membership{
		Server: server.URL,
		Scope:  scope{CLI: true},
		redemption: redemption{
			Permit: grant,
			Upload: uploadToken,
		},
	}

	// 1. /v1/usage must NOT send redundant X-Magpie-Family-Estimate-Meta
	snap := snapshot{Basis: basis, At: now.UnixMilli(), Windows: []window{}}
	if err := member.post(t.Context(), "/v1/usage", member.Upload, &snap, nil); err != nil {
		t.Fatalf("post /v1/usage failed: %v", err)
	}
	// 2. /v1/check (permit) must NOT send redundant X-Magpie-Family-Estimate-Meta
	if err := member.check(t.Context()); err != nil {
		t.Fatalf("check /v1/check failed: %v", err)
	}
	// 3. /v1/check (report) decodes new estimate meta fields strictly
	rep, err := member.report(t.Context())
	if err != nil {
		t.Fatalf("report /v1/check failed: %v", err)
	}
	if len(rep.Pools) != 1 || rep.Pools[0].Estimate != 2116.5 ||
		rep.Pools[0].EstimateBasis != "recovered" ||
		rep.Pools[0].EstimateBias != "low" ||
		rep.Pools[0].EstimateNote != "可能偏低 · 额度回升" {
		t.Fatalf("unexpected decoded pool estimate meta: %+v", rep.Pools)
	}
	// 4. /v1/check (panelReport) also sends header and decodes estimate meta fields
	panelRep, err := member.panelReport(t.Context())
	if err != nil {
		t.Fatalf("panelReport /v1/check failed: %v", err)
	}
	if len(panelRep.Pools) != 1 || panelRep.Pools[0].EstimateBasis != "recovered" ||
		panelRep.Pools[0].EstimateBias != "low" || panelRep.Pools[0].EstimateNote != "可能偏低 · 额度回升" {
		t.Fatalf("unexpected panelReport pool estimate meta: %+v", panelRep.Pools)
	}

	// 5. `agy-usage report` path (dirs.readReport(false).commandReport) preserves estimate meta in JSON output
	dirs := testPaths(t)
	stubIdentity(t, account)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	cacheQuota(t, dirs, now)
	cmdRep := dirs.readReport(false).commandReport
	raw, err := json.Marshal(cmdRep)
	if err != nil {
		t.Fatalf("marshal commandReport: %v", err)
	}
	var decoded struct {
		Report struct {
			Pools []map[string]any `json:"pools"`
		} `json:"report"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal commandReport: %v", err)
	}
	if len(decoded.Report.Pools) != 1 {
		t.Fatalf("expected 1 pool in commandReport, got %s", string(raw))
	}
	p0 := decoded.Report.Pools[0]
	if p0["estimate"] != 2116.5 || p0["estimateBasis"] != "recovered" || p0["estimateBias"] != "low" || p0["estimateNote"] != "可能偏低 · 额度回升" {
		t.Fatalf("commandReport dropped estimate meta fields: %+v", p0)
	}

	// 6. Legacy server compatibility (omitting estimate meta fields must decode cleanly and omit empty fields)
	mu.Lock()
	includeMeta = false
	mu.Unlock()
	legacyRep, err := member.report(t.Context())
	if err != nil {
		t.Fatalf("legacy report decode failed: %v", err)
	}
	if len(legacyRep.Pools) != 1 || legacyRep.Pools[0].Estimate != 2116.5 ||
		legacyRep.Pools[0].EstimateBasis != "" || legacyRep.Pools[0].EstimateBias != "" || legacyRep.Pools[0].EstimateNote != "" {
		t.Fatalf("unexpected legacy pool: %+v", legacyRep.Pools)
	}
	legacyJSON, _ := json.Marshal(legacyRep.Pools[0])
	for _, omitted := range []string{"estimateBasis", "estimateBias", "estimateNote"} {
		if strings.Contains(string(legacyJSON), omitted) {
			t.Fatalf("expected %q to be omitted when empty: %s", omitted, string(legacyJSON))
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, nonReportPath := range []string{"/v1/usage", "/v1/check"} {
		vals := seenEstimateMeta[nonReportPath]
		if len(vals) == 0 {
			t.Fatalf("no request recorded for %s", nonReportPath)
		}
		for i, v := range vals {
			if v != "" {
				t.Fatalf("non-report path %s sent %s=%q, want empty", nonReportPath, hdrEstimateMeta, v)
			}
			if seenPresence[nonReportPath][i] != "" {
				t.Fatalf("non-report path %s sent %s=%q, want empty", nonReportPath, hdrPresence, seenPresence[nonReportPath][i])
			}
		}
	}
	reportVals := seenEstimateMeta["/v1/check:report"]
	if len(reportVals) < 3 {
		t.Fatalf("expected >= 3 report requests (report, panelReport, readReport, legacy), got %d", len(reportVals))
	}
	for i := range reportVals {
		if seenEstimateMeta["/v1/check:report"][i] != "1" ||
			seenEarlyReset["/v1/check:report"][i] != "1" ||
			seenDevices["/v1/check:report"][i] != "1" ||
			seenLimits["/v1/check:report"][i] != "1" ||
			seenPresence["/v1/check:report"][i] != "1" {
			t.Fatalf("report request %d missing unified capability headers: estimateMeta=%q earlyReset=%q devices=%q limits=%q presence=%q",
				i, seenEstimateMeta["/v1/check:report"][i], seenEarlyReset["/v1/check:report"][i],
				seenDevices["/v1/check:report"][i], seenLimits["/v1/check:report"][i], seenPresence["/v1/check:report"][i])
		}
	}
}

func TestBundledPrices93ModelsNormalizationAndZeroCostProtection(t *testing.T) {
	var raw map[string]price
	if err := json.Unmarshal(bundledPrices, &raw); err != nil {
		t.Fatalf("invalid bundled prices.json: %v", err)
	}
	if len(raw) != 95 {
		t.Fatalf("bundled prices.json entry count: got %d, want 95 (94 models + gemini-helium alias)", len(raw))
	}

	cache := t.TempDir()
	// Zero-cost models.json entry must NOT overwrite bundled prices, and partial
	// entries must preserve bundled cache_read / cache_write / cache_write_1h.
	modelsJSON := `{
		"google": {"models": {
			"gemini-helium": {"cost": {}},
			"gemini-4-helium": {"cost": {"input": 0, "output": 0}},
			"gemini-4-neon": {"cost": {"input": 3, "output": 15}}
		}},
		"anthropic": {"models": {
			"claude-opus-5-6": {"cost": {"input": 4, "output": 20}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
		t.Fatal(err)
	}
	prices := loadPrices(cache)

	// Verify zero-cost did not wipe bundled gemini-helium / gemini-4-helium and
	// partial overrides preserved bundled cache_read / cache_write.
	if r := prices.forCall(call{Model: "gemini-helium"}); r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.075 {
		t.Fatalf("zero-cost models.json corrupted gemini-helium: %+v", r)
	}
	if r := prices.forCall(call{Model: "gemini-4-neon"}); r.Input != 3 || r.Output != 15 || r.Read != 0.15 {
		t.Fatalf("partial models.json wiped gemini-4-neon cache_read: %+v", r)
	}
	if r := prices.forCall(call{Model: "claude-opus-5-6"}); r.Input != 4 || r.Output != 20 || r.Read != 0.2 || r.Write != 5 {
		t.Fatalf("partial models.json wiped claude-opus-5-6 cache rates: %+v", r)
	}

	// Verify bidirectional gemini-4-helium <-> gemini-helium lookup on minimal catalogs.
	onlyShort := catalog{"gemini-helium": {rate: rate{Input: 1.5, Output: 7.5, Read: 0.075}}}
	if r := onlyShort.forCall(call{Model: "gemini-4-helium-tiered-high"}); r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.075 {
		t.Fatalf("gemini-4-helium -> gemini-helium fallback failed: %+v", r)
	}
	onlyLong := catalog{"gemini-4-helium": {rate: rate{Input: 1.5, Output: 7.5, Read: 0.075}}}
	if r := onlyLong.forCall(call{Model: "gemini-helium-high"}); r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.075 {
		t.Fatalf("gemini-helium -> gemini-4-helium fallback failed: %+v", r)
	}

	// Verify updated Gemini flash/pro rates ($1.5 / $7.5 / $0.15) and gemini-3.5-flash-lite ($0.3 / $2.5 / $0.03).
	for _, id := range []string{"gemini-2.5-pro", "gemini-3.5-flash", "gemini-3.6-flash", "gemini-3.7-flash", "gemini-3.8-flash", "gemini-flash-latest"} {
		r := prices.forCall(call{Model: id})
		if r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.15 {
			t.Errorf("updated rate mismatch for %s: got %+v, want 1.5/7.5/0.15", id, r)
		}
	}
	for _, id := range []string{"gemini-3.5-flash-lite", "gemini-3.5-flash-lite-high", "gemini-3.5-flash-lite-control"} {
		r := prices.forCall(call{Model: id})
		if r.Input != 0.3 || r.Output != 2.5 || r.Read != 0.03 {
			t.Errorf("gemini-3.5-flash-lite rate mismatch for %s: got %+v, want 0.3/2.5/0.03", id, r)
		}
	}

	// Verify claude-mythos-* -> claude-fable-* fallback.
	if r := prices.forCall(call{Model: "claude-mythos-5-2-high"}); r.Input != 8 || r.Output != 40 || r.Read != 0.2 || r.Write != 10 {
		t.Fatalf("claude-mythos-5-2 fallback failed: %+v", r)
	}

	// Verify full normalization & bundled pricing table across all variants.
	cases := map[string]string{
		"antigravity/gemini-4-neon-high":               "gemini-4-neon",
		"agy-cli/gemini-4-hydrogen-tiered-high":        "gemini-4-hydrogen",
		"agy-cli-plugin/gemini-4-hydrogen-high-tiered": "gemini-4-hydrogen",
		"google/gemini-3.8-flash-tiered":               "gemini-3.8-flash",
		"gemini-3.8-flash-n":                           "gemini-3.8-flash",
		"gemini-4-argon-trial":                         "gemini-4-argon",
		"gemini-4-argon-trial-xhigh":                   "gemini-4-argon",
		"gemini-helium-high":                           "gemini-4-helium",
		"gemini-helium-tiered-high":                    "gemini-4-helium",
		"gemini-pro-orchestrator":                      "gemini-4-carbon",
		"gemini-pro-orchestrator-carbon":               "gemini-4-carbon",
		"gemini-pro-orchestrator-argon":                "gemini-4-argon",
		"gemini-pro-orchestrator-g1-pro":               "gemini-4-argon",
		"gemini-pro-orchestrator-neon":                 "gemini-4-neon",
		"gemini-pro-orchestrator-helium":               "gemini-4-helium",
		"gemini-flash-worker-agy":                      "gemini-4-hydrogen",
		"gemini-flash-worker-agy-extra-high":           "gemini-4-hydrogen",
		"Gemini 4 Neon (XHigh)":                        "gemini-4-neon",
		"Gemini 4 Hydrogen (High)":                     "gemini-4-hydrogen",
		"Orchestrator (Neon)":                          "gemini-4-neon",
		"Orchestrator (Carbon)":                        "gemini-4-carbon",
		"Orchestrator (Argon)":                         "gemini-4-argon",
		"Orchestrator (Helium)":                        "gemini-4-helium",
		"Gemini Flash":                                 "gemini-4-hydrogen",
		"Claude Opus 5.5 (High)":                       "claude-opus-5-5",
		"anthropic/claude-opus-5.6-extra-low":          "claude-opus-5-6",
		"claude-sonnet-5.6-thinking":                   "claude-sonnet-5-6",
		"openai/gpt-oss-120b-medium":                   "gpt-oss-120b",
		"GPT-OSS 120B (Medium)":                        "gpt-oss-120b",
		"gpt-oss-20b":                                  "gpt-oss-20b",
		"gemini-3.1-pro":                               "gemini-3.1-pro-preview",
		"gemini-3-pro":                                 "gemini-3.1-pro-preview",
		"gemini-3-flash":                               "gemini-3-flash-preview",
		"gemini-3.1-flash-lite-preview":                "gemini-3.1-flash-lite",
		"gemini-3-flash-agent":                         "gemini-3.5-flash",
		"gemini-3.5-flash-lite":                        "gemini-3.5-flash-lite",
		"gemini-3.5-flash-lite-control":                "gemini-3.5-flash-lite",
		"gemini-4-neon-control":                        "gemini-4-neon",
		"gemini-4-neon-control-high":                   "gemini-4-neon",
		"gemini-4-neon-high-control":                   "gemini-4-neon",
		"gemini-4-neon-tiered-control":                 "gemini-4-neon",
		"gemini-4-neon-control-tiered":                 "gemini-4-neon",
		"gemini-4-neon-control-v2":                     "gemini-4-neon",
		"gemini-4-neon-variant-1":                      "gemini-4-neon",
		"gemini-4-neon-treatment-a":                    "gemini-4-neon",
		"gemini-4-neon-treatment-a-high":               "gemini-4-neon",
		"gemini-4-neon-shadow":                         "gemini-4-neon",
		"gemini-4-neon-experiment":                     "gemini-4-neon",
		"gemini-4-carbon-treatment":                    "gemini-4-carbon",
		"gemini-4-helium-canary":                       "gemini-4-helium",
		"gemini-4-hydrogen-baseline":                   "gemini-4-hydrogen",
	}
	for input, want := range cases {
		if got := familyID(input); got != want {
			t.Errorf("familyID(%q) = %q, want %q", input, got, want)
		}
		var bill amount
		_, ok := bill.addPart(call{Model: input, tokens: tokens{Input: 1000, Output: 500, Read: 2000}}, prices)
		if !ok || bill.Unpriced != 0 || bill.total() <= 0 || len(bill.Models) != 1 || bill.Models[0].Model != want {
			t.Errorf("pricing %q failed: ok=%v bill=%+v", input, ok, bill)
		}
	}

	// Must NOT blindly strip -exp (preserves exact keys like gemini-2.0-pro-exp-02-05).
	for _, preserved := range []string{
		"gemini-2.0-pro-exp-02-05",
		"gemini-2.5-pro-exp-03-25",
		"gemini-2.0-flash-exp",
	} {
		if got := familyID(preserved); got != preserved {
			t.Errorf("familyID(%q) = %q, want preserved %q", preserved, got, preserved)
		}
	}
}

func TestAddPartRecordsUnpricedModelNamesAndUnknownFallback(t *testing.T) {
	prices := loadPrices(t.TempDir())
	var bill amount

	_, ok1 := bill.addPart(call{Model: "gemini-brand-new-x-high", Overlap: true, tokens: tokens{Input: 1200, Output: 300, Read: 4000, Write: 500}}, prices)
	_, ok2 := bill.addPart(call{Model: "gemini-brand-new-x-low", tokens: tokens{Input: 800, Output: 200, Read: 1000}}, prices)
	_, ok3 := bill.addPart(call{Model: "   ", tokens: tokens{Input: 500, Output: 100}}, prices)
	if ok1 || ok2 || ok3 {
		t.Fatalf("expected all 3 calls unpriced, got %v %v %v", ok1, ok2, ok3)
	}
	if bill.Unpriced != 3 || bill.total() != 0 {
		t.Fatalf("unexpected bill totals: %+v", bill)
	}
	if len(bill.Models) != 2 {
		t.Fatalf("expected 2 unpriced model entries, got %+v", bill.Models)
	}
	m0 := bill.Models[0]
	if m0.Model != "gemini-brand-new" || m0.Unpriced != 2 || m0.InputTokens != 2000 || m0.OutputTokens != 500 || m0.CacheTokens != 5500 || !m0.Overlap || !m0.Incomplete || m0.total() != 0 {
		t.Fatalf("unexpected aggregated unpriced model entry: %+v", m0)
	}
	m1 := bill.Models[1]
	if m1.Model != "unknown" || m1.Unpriced != 1 || m1.InputTokens != 500 || m1.OutputTokens != 100 || m1.total() != 0 {
		t.Fatalf("unexpected empty-model fallback entry: %+v", m1)
	}
}

func TestNormalizationAndPricing66Vectors(t *testing.T) {
	prices := loadPrices(t.TempDir())

	type vector struct {
		input      string
		wantFamily string
		wantPriced bool
		wantIn     float64
		wantOut    float64
		wantRead   float64
	}

	vectors := []vector{
		// 1-10: Iterative deployment suffix stripping combined with effort/experiment/tiered/trial suffixes.
		{input: "gemini-4-argon-d-high", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "gemini-4-argon-d", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "gemini-4-carbon-a-control", wantFamily: "gemini-4-carbon", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "gemini-4-carbon-d-high", wantFamily: "gemini-4-carbon", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "gemini-4-neon-b-tiered-high", wantFamily: "gemini-4-neon", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.15},
		{input: "gemini-3.8-flash-n", wantFamily: "gemini-3.8-flash", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.15},
		{input: "gemini-3.8-flash-n-high", wantFamily: "gemini-3.8-flash", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.15},
		{input: "gemini-4-helium-x-trial", wantFamily: "gemini-4-helium", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "gemini-4-hydrogen-z-control-high", wantFamily: "gemini-4-hydrogen", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "gemini-4-carbon-ultra-d-high", wantFamily: "gemini-4-carbon-ultra", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},

		// 11-16: Case and leading/trailing whitespace normalization.
		{input: "  GEMINI-4-ARGON-D-HIGH  ", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "  Gemini-4-Carbon  ", wantFamily: "gemini-4-carbon", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "  Claude-Sonnet-4-6-20260514  ", wantFamily: "claude-sonnet-4-6-20260514", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.3},
		{input: "  GPT-6.1-Sol-2026-09-29  ", wantFamily: "gpt-6.1-sol-2026-09-29", wantPriced: true, wantIn: 2, wantOut: 10, wantRead: 0.1},
		{input: "  Claude-Haiku-4-5-20251001  ", wantFamily: "claude-haiku-4-5-20251001", wantPriced: true, wantIn: 1, wantOut: 5, wantRead: 0.1},
		{input: "  CLAUDE-MYTHOS-5-2-HIGH  ", wantFamily: "claude-fable-5-2", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.2},

		// 17-22: Snapshot date suffix fallback (-YYYYMMDD and -YYYY-MM-DD).
		{input: "claude-sonnet-4-6-20260514", wantFamily: "claude-sonnet-4-6-20260514", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.3},
		{input: "gpt-6.1-sol-2026-09-29", wantFamily: "gpt-6.1-sol-2026-09-29", wantPriced: true, wantIn: 2, wantOut: 10, wantRead: 0.1},
		{input: "claude-opus-5-5-20261001", wantFamily: "claude-opus-5-5-20261001", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "anthropic/claude-sonnet-4.6-20260514-high", wantFamily: "claude-sonnet-4-6-20260514", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.3},
		{input: "openai/gpt-6.1-sol-2026-09-29-medium", wantFamily: "gpt-6.1-sol-2026-09-29", wantPriced: true, wantIn: 2, wantOut: 10, wantRead: 0.1},
		{input: "claude-mythos-5-2-20261001", wantFamily: "claude-fable-5-2-20261001", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.2},

		// 23-29: Unified claude-mythos-* -> claude-fable-* mapping in familyID and addPart.
		{input: "claude-mythos-5", wantFamily: "claude-fable-5", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 1},
		{input: "claude-mythos-5-1", wantFamily: "claude-fable-5-1", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.25},
		{input: "claude-mythos-5-2", wantFamily: "claude-fable-5-2", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.2},
		{input: "claude-mythos-5-2-high", wantFamily: "claude-fable-5-2", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.2},
		{input: "anthropic/claude-mythos-5.1-extra-high", wantFamily: "claude-fable-5-1", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.25},
		{input: "Claude Mythos 5.2 (High)", wantFamily: "claude-fable-5-2", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.2},
		{input: "Claude Mythos 5.1 (Medium)", wantFamily: "claude-fable-5-1", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.25},

		// 30-33: Exact date keys in prices.json preserved without stripping.
		{input: "claude-haiku-4-5-20251001", wantFamily: "claude-haiku-4-5-20251001", wantPriced: true, wantIn: 1, wantOut: 5, wantRead: 0.1},
		{input: "claude-opus-4-5-20251101", wantFamily: "claude-opus-4-5-20251101", wantPriced: true, wantIn: 5, wantOut: 25, wantRead: 0.5},
		{input: "gpt-4o-2024-08-06", wantFamily: "gpt-4o-2024-08-06", wantPriced: true, wantIn: 2.5, wantOut: 10, wantRead: 1.25},
		{input: "gpt-4o-2024-11-20", wantFamily: "gpt-4o-2024-11-20", wantPriced: true, wantIn: 2.5, wantOut: 10, wantRead: 1.25},

		// 34-36: -exp-MM-DD and -exp keys preserved untouched (not in bundled prices.json).
		{input: "gemini-2.0-pro-exp-02-05", wantFamily: "gemini-2.0-pro-exp-02-05", wantPriced: false},
		{input: "gemini-2.5-pro-exp-03-25", wantFamily: "gemini-2.5-pro-exp-03-25", wantPriced: false},
		{input: "gemini-2.0-flash-exp", wantFamily: "gemini-2.0-flash-exp", wantPriced: false},

		// 37-54: Gemini family aliases, role aliases, display names, prefixes, and experiments.
		{input: "antigravity/gemini-4-neon-high", wantFamily: "gemini-4-neon", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.15},
		{input: "agy-cli/gemini-4-hydrogen-tiered-high", wantFamily: "gemini-4-hydrogen", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "agy-cli-plugin/gemini-4-hydrogen-high-tiered", wantFamily: "gemini-4-hydrogen", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "google/gemini-3.8-flash-tiered", wantFamily: "gemini-3.8-flash", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.15},
		{input: "gemini-4-argon-trial-xhigh", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "gemini-helium-tiered-high", wantFamily: "gemini-4-helium", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "gemini-pro-orchestrator", wantFamily: "gemini-4-carbon", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "gemini-pro-orchestrator-argon", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "gemini-pro-orchestrator-g1-pro", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "gemini-pro-orchestrator-neon", wantFamily: "gemini-4-neon", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.15},
		{input: "gemini-pro-orchestrator-helium", wantFamily: "gemini-4-helium", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "gemini-flash-worker-agy-extra-high", wantFamily: "gemini-4-hydrogen", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "Gemini 4 Neon (XHigh)", wantFamily: "gemini-4-neon", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.15},
		{input: "Orchestrator (Carbon)", wantFamily: "gemini-4-carbon", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "Orchestrator (Argon)", wantFamily: "gemini-4-argon", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "Gemini Flash", wantFamily: "gemini-4-hydrogen", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.075},
		{input: "gemini-3.1-pro", wantFamily: "gemini-3.1-pro-preview", wantPriced: true, wantIn: 2, wantOut: 12, wantRead: 0.2},
		{input: "gemini-3-flash-agent", wantFamily: "gemini-3.5-flash", wantPriced: true, wantIn: 1.5, wantOut: 7.5, wantRead: 0.15},

		// 55-66: Claude & GPT families plus carbon prefix fallback.
		{input: "Claude Opus 5.5 (High)", wantFamily: "claude-opus-5-5", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "anthropic/claude-opus-5.6-extra-low", wantFamily: "claude-opus-5-6", wantPriced: true, wantIn: 4, wantOut: 20, wantRead: 0.2},
		{input: "claude-sonnet-5.6-thinking", wantFamily: "claude-sonnet-5-6", wantPriced: true, wantIn: 2, wantOut: 10, wantRead: 0.1},
		{input: "claude-fable-5-1", wantFamily: "claude-fable-5-1", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.25},
		{input: "claude-haiku-5-5", wantFamily: "claude-haiku-5-5", wantPriced: true, wantIn: 0.1, wantOut: 0.5, wantRead: 0.01},
		{input: "openai/gpt-oss-120b-medium", wantFamily: "gpt-oss-120b", wantPriced: true, wantIn: 0.15, wantOut: 0.6, wantRead: 0.015},
		{input: "GPT-OSS 120B (Medium)", wantFamily: "gpt-oss-120b", wantPriced: true, wantIn: 0.15, wantOut: 0.6, wantRead: 0.015},
		{input: "gpt-6.2-astra", wantFamily: "gpt-6.2-astra", wantPriced: true, wantIn: 8, wantOut: 40, wantRead: 0.4},
		{input: "gpt-6.1-terra", wantFamily: "gpt-6.1-terra", wantPriced: true, wantIn: 1, wantOut: 5, wantRead: 0.05},
		{input: "gpt-5.4-mini", wantFamily: "gpt-5.4-mini", wantPriced: true, wantIn: 0.75, wantOut: 4.5, wantRead: 0.075},
		{input: "gemini-4-carbon-pro", wantFamily: "gemini-4-carbon-pro", wantPriced: true, wantIn: 10, wantOut: 50, wantRead: 0.5},
		{input: "gemini-4-neon-treatment-a-high", wantFamily: "gemini-4-neon", wantPriced: true, wantIn: 3, wantOut: 15, wantRead: 0.15},
	}

	if len(vectors) != 66 {
		t.Fatalf("expected 66 vectors, got %d", len(vectors))
	}

	for _, tc := range vectors {
		if got := familyID(tc.input); got != tc.wantFamily {
			t.Errorf("familyID(%q) = %q, want %q", tc.input, got, tc.wantFamily)
		}
		r := prices.forCall(call{Model: tc.input})
		var bill amount
		_, priced := bill.addPart(call{
			Model:  tc.input,
			tokens: tokens{Input: 1000, Output: 500, Read: 2000},
		}, prices)
		if priced != tc.wantPriced {
			t.Errorf("addPart(%q) priced = %v, want %v (rate=%+v)", tc.input, priced, tc.wantPriced, r)
			continue
		}
		if len(bill.Models) != 1 || bill.Models[0].Model != tc.wantFamily {
			t.Errorf("addPart(%q) reported model = %+v, want %q", tc.input, bill.Models, tc.wantFamily)
		}
		if tc.wantPriced {
			if r.Input != tc.wantIn || r.Output != tc.wantOut || r.Read != tc.wantRead {
				t.Errorf("forCall(%q) = {In:%v Out:%v Read:%v}, want {In:%v Out:%v Read:%v}",
					tc.input, r.Input, r.Output, r.Read, tc.wantIn, tc.wantOut, tc.wantRead)
			}
			if bill.Unpriced != 0 || bill.total() <= 0 {
				t.Errorf("addPart(%q) unexpected bill: %+v", tc.input, bill)
			}
		}
	}

	// Verify exact date keys in the catalog take precedence over unsuffixed base keys,
	// even when input has uppercase letters or surrounding whitespace.
	custom := catalog{
		"gpt-4o":                    {rate: rate{Input: 2.5, Output: 10, Read: 1.25}},
		"gpt-4o-2024-08-06":         {rate: rate{Input: 9.9, Output: 19.9, Read: 0.99}},
		"claude-haiku-4-5":          {rate: rate{Input: 1, Output: 5, Read: 0.1}},
		"claude-haiku-4-5-20251001": {rate: rate{Input: 1.5, Output: 7.5, Read: 0.15}},
	}
	if r := custom.forCall(call{Model: "  GPT-4o-2024-08-06  "}); r.Input != 9.9 || r.Output != 19.9 || r.Read != 0.99 {
		t.Fatalf("exact dated key gpt-4o-2024-08-06 did not take precedence: %+v", r)
	}
	if r := custom.forCall(call{Model: "  Claude-Haiku-4-5-20251001  "}); r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.15 {
		t.Fatalf("exact dated key claude-haiku-4-5-20251001 did not take precedence: %+v", r)
	}
	if r := custom.forCall(call{Model: "gpt-4o-2026-09-29"}); r.Input != 2.5 || r.Output != 10 || r.Read != 1.25 {
		t.Fatalf("undated fallback for gpt-4o-2026-09-29 failed: %+v", r)
	}
}

func TestParseUsageAndLocalUsageNormalizeOrchestratorAndWorkerModels(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	grant := testPermit(now)
	reset := now.Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)
	raw := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"displayName":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini 3.1 Pro, Orchestrator (Neon), Orchestrator (Helium)","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.7,"reset_time":"` + reset + `"}]},` +
		`{"displayName":"Claude and GPT models","description":"Models within this group: Claude Opus 5.6, GPT-OSS 120B","buckets":[{"id":"3p-weekly","window":"weekly","remaining_fraction":0.8,"reset_time":"` + reset + `"}]}]}}}`)

	readings, err := parseUsageWithReason(raw, account, grant, now.UnixMilli())
	if err != nil || len(readings) != 2 {
		t.Fatalf("parseUsageWithReason failed: err=%v readings=%+v", err, readings)
	}
	for _, want := range []string{"gemini-4-neon", "gemini-3.1-pro-preview", "gemini-4-helium", "gemini-4-hydrogen"} {
		if !containsString(readings[0].Models, want) {
			t.Errorf("Gemini pool missing normalized model %q: %+v", want, readings[0].Models)
		}
	}
	for _, want := range []string{"claude-opus-5-6", "gpt-oss-120b"} {
		if !containsString(readings[1].Models, want) {
			t.Errorf("Claude & GPT pool missing normalized model %q: %+v", want, readings[1].Models)
		}
	}

	localReadings := parseLocalUsage(raw, account, grant, now.UnixMilli())
	if len(localReadings) != 2 {
		t.Fatalf("parseLocalUsage failed: %+v", localReadings)
	}
	for _, lr := range localReadings {
		if lr.Pool == "Gemini" {
			for _, want := range []string{"gemini-4-neon", "gemini-3.1-pro-preview", "gemini-4-helium", "gemini-4-hydrogen"} {
				if !containsString(lr.Models, want) {
					t.Errorf("parseLocalUsage Gemini missing %q: %+v", want, lr.Models)
				}
			}
		}
	}

	// Verify local agy.exe pool matching accepts A/B experiment-suffixed Gemini models.
	for _, variant := range []string{
		"gemini-4-neon-control",
		"gemini-4-neon-control-high",
		"gemini-4-neon-high-control",
		"gemini-4-neon-tiered-control",
		"gemini-4-neon-treatment-a",
		"gemini-4-helium-canary",
		"gemini-4-hydrogen-baseline",
	} {
		if !readingAcceptsModel(readings[0], readings, variant) {
			t.Errorf("local Gemini pool rejected %q (normalized %q)", variant, familyID(variant))
		}
		if readingAcceptsModel(readings[1], readings, variant) {
			t.Errorf("Claude & GPT pool wrongly accepted %q", variant)
		}
	}
}

func TestGemini4CarbonNewRatesAndSuffixVariants(t *testing.T) {
	// Verify raw bundled prices.json fields (including input_audio) for gemini-4-carbon
	// and verify gemini-4-argon remains untouched.
	var raw map[string]struct {
		Input      float64 `json:"input"`
		InputAudio float64 `json:"input_audio"`
		Output     float64 `json:"output"`
		CacheRead  float64 `json:"cache_read"`
	}
	if err := json.Unmarshal(bundledPrices, &raw); err != nil {
		t.Fatalf("failed to unmarshal bundledPrices: %v", err)
	}
	carbonRaw, ok := raw["gemini-4-carbon"]
	if !ok || carbonRaw.Input != 10 || carbonRaw.InputAudio != 10 || carbonRaw.Output != 50 || carbonRaw.CacheRead != 0.5 {
		t.Fatalf("bundled gemini-4-carbon mismatch: ok=%v got=%+v want={10 10 50 0.5}", ok, carbonRaw)
	}
	argonRaw, ok := raw["gemini-4-argon"]
	if !ok || argonRaw.Input != 4 || argonRaw.InputAudio != 4 || argonRaw.Output != 20 || argonRaw.CacheRead != 0.2 {
		t.Fatalf("bundled gemini-4-argon changed unexpectedly: ok=%v got=%+v want={4 4 20 0.2}", ok, argonRaw)
	}

	// Simulate stale Magpie models.json carrying old gemini-4-carbon rates (4/20/0.2):
	// new carbon floor/pricing (12/60/0.6) must still apply, while argon stays 4/20/0.2.
	cache := t.TempDir()
	staleModels := `{
		"google": {
			"models": {
				"gemini-4-carbon": {"cost": {"input": 4, "input_audio": 4, "output": 20, "cache_read": 0.2}},
				"gemini-4-argon": {"cost": {"input": 4, "input_audio": 4, "output": 20, "cache_read": 0.2}}
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(staleModels), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		prices catalog
	}{
		{name: "bundled", prices: loadPrices(t.TempDir())},
		{name: "stale-models-json", prices: loadPrices(cache)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variants := []string{
				"gemini-4-carbon",
				"gemini-4-carbon-d",
				"gemini-4-carbon-low",
				"gemini-4-carbon-medium",
				"gemini-4-carbon-high",
				"gemini-4-carbon-xhigh",
				"gemini-4-carbon-extra-high",
				"gemini-4-carbon-tiered",
				"gemini-4-carbon-tiered-high",
				"gemini-4-carbon-high-tiered",
				"gemini-4-carbon-trial",
				"gemini-4-carbon-trial-xhigh",
				"gemini-4-carbon-control",
				"gemini-4-carbon-control-high",
				"gemini-4-carbon-control-v2",
				"gemini-4-carbon-treatment",
				"gemini-4-carbon-treatment-a-high",
				"gemini-4-carbon-baseline",
				"gemini-4-carbon-canary",
				"gemini-4-carbon-shadow",
				"gemini-4-carbon-experiment",
				"gemini-4-carbon-variant-1",
				"antigravity/gemini-4-carbon-high",
				"google/gemini-4-carbon-tiered",
				"gemini-carbon",
				"gemini-pro-orchestrator",
				"gemini-pro-orchestrator-carbon",
				"Orchestrator (Carbon)",
			}
			for _, model := range variants {
				if got := familyID(model); got != "gemini-4-carbon" {
					t.Errorf("familyID(%q) = %q, want gemini-4-carbon", model, got)
				}
				r := tc.prices.forCall(call{Model: model})
				if r.Input != 10 || r.Output != 50 || r.Read != 0.5 {
					t.Errorf("forCall(%q) = %+v, want {Input:10 Output:50 Read:0.5}", model, r)
				}
				var bill amount
				part, priced := bill.addPart(call{
					Model:  model,
					tokens: tokens{Input: 1_000_000, Output: 100_000, Read: 1_000_000},
				}, tc.prices)
				// 1M*10/1e6 + 100k*50/1e6 + 1M*0.5/1e6 = 10 + 5 + 0.5 = $15.50
				if !priced || bill.Unpriced != 0 || math.Abs(part.total()-15.50) > 1e-9 {
					t.Errorf("addPart(%q) = (%+v, %v), want total=15.50", model, part, priced)
				}
			}

			for _, argonModel := range []string{"gemini-4-argon", "gemini-4-argon-trial", "gemini-4-argon-high"} {
				r := tc.prices.forCall(call{Model: argonModel})
				if r.Input != 4 || r.Output != 20 || r.Read != 0.2 {
					t.Errorf("argon rate changed for %q: got %+v, want {Input:4 Output:20 Read:0.2}", argonModel, r)
				}
			}
		})
	}
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestLogIDsTrailingPartialLineAndOverlongAuth(t *testing.T) {
	dir := t.TempDir()
	authLine := "I1222 09:05:20.275008       1 server_oauth.go:215] applyAuthResult: email=" + account + ", authMethod=consumer, quotaProject=\r\n"
	resp1 := "I1222 09:05:22.330498    1855 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: resp-partial-ok-00001\r\n"

	// 1. Trailing partial normal line, truncated ResponseID, or truncated applyAuthResult after valid auth
	// must be ignored rather than invalidating previously authenticated ResponseIDs.
	partials := []struct {
		name string
		tail string
	}{
		{"normal-tail", "I1222 09:06:00.000000 1 worker.go:10] still writing"},
		{"partial-response", "I1222 09:06:00.000000 1 http_helpers.go:92] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t2 ResponseID: resp-incomp"},
		{"partial-auth", "I1222 09:06:00.000000 1 server_oauth.go:215] applyAuthResult: email=other@exam"},
	}
	for _, tc := range partials {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".log")
			if err := os.WriteFile(p, []byte(authLine+resp1+tc.tail), 0600); err != nil {
				t.Fatal(err)
			}
			ids, ok := logIDs(p, account)
			if !ok || len(ids) != 1 || ids[0] != "resp-partial-ok-00001" {
				t.Fatalf("case %s: expected ok=true with 1 id, got ok=%v ids=%v", tc.name, ok, ids)
			}
		})
	}

	// 2. A log with ONLY a trailing partial applyAuthResult and no prior complete auth must stay invalid.
	onlyPartialAuth := filepath.Join(dir, "only-partial-auth.log")
	if err := os.WriteFile(onlyPartialAuth, []byte("I1222 09:05:20.275008 1 server_oauth.go:215] applyAuthResult: email="+account+", authMethod=consumer, quotaProject="), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := logIDs(onlyPartialAuth, account); ok {
		t.Fatal("expected log with only trailing partial auth line to be invalid")
	}

	// 3. Overlong (>128 KiB) line whose first chunk contains applyAuthResult: must fail closed.
	overlongAuth := filepath.Join(dir, "overlong-auth.log")
	badLong := "I1222 09:06:00.000000 1 server_oauth.go:215] applyAuthResult: " + strings.Repeat("x", 200<<10) + "\r\n"
	if err := os.WriteFile(overlongAuth, []byte(authLine+resp1+badLong), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := logIDs(overlongAuth, account); ok {
		t.Fatal("expected overlong applyAuthResult line to fail closed")
	}

	// 3b. Overlong (>128 KiB) line where applyAuthResult: appears AFTER 128 KiB or straddles the 128 KiB boundary must fail closed.
	overlongAuthAfter := filepath.Join(dir, "overlong-auth-after.log")
	badAfter := "I1222 09:06:00.000000 1 dump.go:1] " + strings.Repeat("a", 160<<10) + " applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\r\n"
	if err := os.WriteFile(overlongAuthAfter, []byte(authLine+resp1+badAfter), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := logIDs(overlongAuthAfter, account); ok {
		t.Fatal("expected overlong line with applyAuthResult after 128 KiB to fail closed")
	}

	overlongAuthStraddle := filepath.Join(dir, "overlong-auth-straddle.log")
	prefixStraddle := "I1222 09:06:00.000000 1 dump.go:1] "
	padLen := desktopLogBufBytes - len(prefixStraddle) - 6 // split "applyAuthResult:" across 128 KiB boundary
	badStraddle := prefixStraddle + strings.Repeat("b", padLen) + "applyAuthResult: email=other@example.invalid" + strings.Repeat("c", 1024) + "\r\n"
	if err := os.WriteFile(overlongAuthStraddle, []byte(authLine+resp1+badStraddle), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := logIDs(overlongAuthStraddle, account); ok {
		t.Fatal("expected overlong line with applyAuthResult straddling 128 KiB boundary to fail closed")
	}

	// 3c. Total scan byte budget and maxLogIDEntries cap must fail closed.
	t.Run("scan-byte-budget-fail-closed", func(t *testing.T) {
		origBytes := maxDesktopLogBytes
		maxDesktopLogBytes = 1024
		t.Cleanup(func() { maxDesktopLogBytes = origBytes })
		overBudget := filepath.Join(dir, "over-budget.log")
		content := authLine + resp1 + strings.Repeat("I1222 09:06:01.000000 1 info.go:1] "+strings.Repeat("z", 100)+"\r\n", 20)
		if err := os.WriteFile(overBudget, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := logIDs(overBudget, account); ok {
			t.Fatal("expected logIDs exceeding byte budget to fail closed")
		}
	})
	t.Run("max-id-entries-fail-closed", func(t *testing.T) {
		origMax := maxLogIDEntries
		maxLogIDEntries = 2
		t.Cleanup(func() { maxLogIDEntries = origMax })
		cappedLog := filepath.Join(dir, "capped-ids.log")
		resp2 := "I1222 09:05:24.000000 1 http_helpers.go:90] URL: https://cloudcode-pa.googleapis.com/v1internal:generateContent Trace: t2 ResponseID: resp-partial-ok-00002\r\n"
		resp3 := "I1222 09:05:25.000000 1 http_helpers.go:90] URL: https://cloudcode-pa.googleapis.com/v1internal:generateContent Trace: t3 ResponseID: resp-partial-ok-00003\r\n"
		if err := os.WriteFile(cappedLog, []byte(authLine+resp1+resp2), 0600); err != nil {
			t.Fatal(err)
		}
		if ids, ok := logIDs(cappedLog, account); !ok || len(ids) != 2 {
			t.Fatalf("expected 2 IDs within cap to succeed, got ids=%v ok=%v", ids, ok)
		}
		if err := os.WriteFile(cappedLog, []byte(authLine+resp1+resp2+resp3), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := logIDs(cappedLog, account); ok {
			t.Fatal("expected logIDs exceeding maxLogIDEntries to fail closed")
		}
	})

	// 4. End-to-end evidence() with active CLI log ending in a partial line must NOT mark calls as foreign-owner.
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	logDir := filepath.Join(cli, "log")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	activeLog := filepath.Join(logDir, "acp-server-20261222_090522-7340.log")
	if err := os.WriteFile(activeLog, []byte(authLine+resp1+"I1222 09:06:00.000000 1 partial line without newline"), 0600); err != nil {
		t.Fatal(err)
	}
	writeStep(t, cli, "conv-active", "resp-partial-ok-00001", "gemini-4-neon-d", now.Add(-5*time.Minute), tokens{Input: 10000, Output: 2000})
	calls, skips := dirs.evidence(t.Context(), scope{CLI: true}, account, anchorBook{}, now.Add(-time.Hour), now)
	if _, ok := calls["resp-partial-ok-00001"]; !ok {
		t.Fatalf("active CLI log with trailing partial line dropped valid call: calls=%+v skips=%v", calls, skips)
	}
	if skips["foreign-owner"] != 0 {
		t.Fatalf("unexpected foreign-owner skips: %v", skips)
	}
}

func TestGemini4HeliumAndHydrogenStayAtListPriceBesideCarbon25x(t *testing.T) {
	// v0.4.16 recalibrated only gemini-4-carbon (2.5x its $4/$20 original);
	// Helium and Hydrogen stay one price class at $1.50/$7.50/$0.075.
	var raw map[string]struct {
		Input      float64 `json:"input"`
		InputAudio float64 `json:"input_audio"`
		Output     float64 `json:"output"`
		CacheRead  float64 `json:"cache_read"`
	}
	if err := json.Unmarshal(bundledPrices, &raw); err != nil {
		t.Fatalf("failed to unmarshal bundledPrices: %v", err)
	}
	for _, id := range []string{"gemini-4-helium", "gemini-helium", "gemini-4-hydrogen"} {
		got, ok := raw[id]
		if !ok || got.Input != 1.5 || got.InputAudio != 1.5 || got.Output != 7.5 || got.CacheRead != 0.075 {
			t.Fatalf("bundled %s changed: ok=%v got=%+v want={1.5 1.5 7.5 0.075}", id, ok, got)
		}
	}
	prices := loadPrices(t.TempDir())
	for _, model := range []string{
		"gemini-4-helium", "gemini-helium", "gemini-4-helium-high", "gemini-helium-tiered-high",
		"gemini-4-helium-control", "gemini-pro-orchestrator-helium", "Orchestrator (Helium)",
		"gemini-4-hydrogen", "gemini-4-hydrogen-tiered-high", "gemini-4-hydrogen-baseline",
		"gemini-flash-worker-agy", "Gemini Flash",
	} {
		r := prices.forCall(call{Model: model})
		if r.Input != 1.5 || r.Output != 7.5 || r.Read != 0.075 {
			t.Errorf("forCall(%q) = %+v, want {Input:1.5 Output:7.5 Read:0.075}", model, r)
		}
	}
	carbon := prices.forCall(call{Model: "gemini-4-carbon-high"})
	neon := prices.forCall(call{Model: "gemini-4-neon"})
	if carbon.Input/neon.Input != 10.0/3 || carbon.Output/neon.Output != 50.0/15 {
		t.Errorf("carbon:neon = %+v : %+v, want 10/3 on input and output", carbon, neon)
	}
}

func setupSyncFixture(t *testing.T, now time.Time) (*fakeFamily, *httptest.Server, paths) {
	t.Helper()
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	t.Cleanup(server.Close)
	dirs := testPaths(t)
	stubIdentity(t, account)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-00001")
	writeStep(t, cli, "conv-1", "response-00001", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 100000, Output: 30000, Read: 1000000})
	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)
	return family, server, dirs
}

func TestUsageRejectedDoesNotEnqueuePending(t *testing.T) {
	now := time.Now()
	family, server, dirs := setupSyncFixture(t, now)
	family.usageStatus = http.StatusBadRequest

	before := time.Now()
	st := dirs.syncRun(true)
	if st.State != "rejected" || st.Pending || st.Retry != 0 || len(family.uploads) != 0 {
		t.Fatalf("expected rejected without pending or backoff, got %+v uploads=%d", st, len(family.uploads))
	}
	if st.Next < before.Add(290*time.Second).UnixMilli() {
		t.Fatalf("expected normal interval scheduling (>=290s), got next=%d (before=%d)", st.Next, before.UnixMilli())
	}
	var saved stateData
	if err := dirs.load(stateFile, &saved); err != nil {
		t.Fatalf("load state.dat: %v", err)
	}
	if saved.Pending != nil || saved.Retry != 0 || saved.LastState != "rejected" {
		t.Fatalf("unexpected persisted state after 400 rejection: %+v", saved)
	}

	// Verify only HTTP 400 maps to rejected, while other non-401/403 4xx
	// responses (e.g. proxy/CDN/routing errors 404/405/410/413/422) stay offline.
	member := membership{
		Server:     server.URL,
		redemption: redemption{Permit: family.permit, Upload: family.upload},
	}
	family.usageStatus = http.StatusBadRequest
	if err := member.post(t.Context(), "/v1/usage", member.Upload, &snapshot{Basis: basis, At: now.UnixMilli()}, nil); !errors.Is(err, rejected) {
		t.Fatalf("HTTP 400 mapped to %v, want rejected", err)
	}
	for _, code := range []int{
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusGone,
		http.StatusRequestEntityTooLarge,
		http.StatusUnprocessableEntity,
	} {
		family.usageStatus = code
		err := member.post(t.Context(), "/v1/usage", member.Upload, &snapshot{Basis: basis, At: now.UnixMilli()}, nil)
		if !errors.Is(err, offline) {
			t.Fatalf("HTTP %d mapped to %v, want offline", code, err)
		}
	}
}

func TestUsagePoisonPendingClearedOn400AndFreshSnapshotSent(t *testing.T) {
	now := time.Now()
	family, _, dirs := setupSyncFixture(t, now)

	// Pre-populate slot state with a poison pending snapshot that passes the local
	// binding and 24h validity checks but fails server-side validation (HTTP 400).
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatalf("loadMemberships: %v", err)
	}
	slotKey, slot, ok := store.slotForLogin(account)
	if !ok {
		t.Fatalf("missing slot for %s", account)
	}
	poison := &snapshot{
		Basis: basis,
		At:    now.Add(-2 * time.Minute).UnixMilli(),
		Windows: []window{
			{Pool: "invalid-pool-name", Codes: []string{family.permit.Code}},
		},
	}
	initial := stateData{
		Version:        version,
		Interval:       300,
		Retry:          30000,
		LastState:      "offline",
		Pending:        poison,
		PendingBinding: slot.Member.localBinding(account),
	}
	if err := dirs.saveSlotState(slotKey, initial, false); err != nil {
		t.Fatalf("save poison slot state: %v", err)
	}

	st := dirs.syncRun(true)
	if st.State != "sent" || st.Pending || st.Retry != 0 {
		t.Fatalf("expected poison pending cleared and fresh snapshot sent, got %+v", st)
	}
	if family.usageRequests != 2 || len(family.uploads) != 1 {
		t.Fatalf("expected 2 /v1/usage attempts (poison 400 + fresh 204) and 1 accepted upload, got requests=%d uploads=%d", family.usageRequests, len(family.uploads))
	}
	var saved stateData
	if err := dirs.load(stateFile, &saved); err != nil {
		t.Fatalf("load state.dat: %v", err)
	}
	if saved.Pending != nil || saved.PendingBinding != "" || saved.Retry != 0 || saved.LastState != "sent" {
		t.Fatalf("expected clean persisted state after recovery, got %+v", saved)
	}
}

func TestUsagePoisonPendingClearedEvenWhenFreshSnapshotAlsoRejected(t *testing.T) {
	now := time.Now()
	family, _, dirs := setupSyncFixture(t, now)

	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatalf("loadMemberships: %v", err)
	}
	slotKey, slot, ok := store.slotForLogin(account)
	if !ok {
		t.Fatalf("missing slot for %s", account)
	}
	poison := &snapshot{
		Basis: basis,
		At:    now.Add(-2 * time.Minute).UnixMilli(),
		Windows: []window{
			{Pool: "invalid-pool-name", Codes: []string{family.permit.Code}},
		},
	}
	if err := dirs.saveSlotState(slotKey, stateData{
		Version:        version,
		Interval:       300,
		Retry:          30000,
		LastState:      "offline",
		Pending:        poison,
		PendingBinding: slot.Member.localBinding(account),
	}, false); err != nil {
		t.Fatalf("save poison slot state: %v", err)
	}

	// Simulate persistent 400 (e.g. local clock still skewed >5m).
	family.usageStatus = http.StatusBadRequest
	st := dirs.syncRun(true)
	if st.State != "rejected" || st.Pending || st.Retry != 0 {
		t.Fatalf("expected rejected with cleared pending and reset retry, got %+v", st)
	}
	if family.usageRequests != 2 || len(family.uploads) != 0 {
		t.Fatalf("expected exactly 2 /v1/usage attempts without looping, got requests=%d uploads=%d", family.usageRequests, len(family.uploads))
	}
	var saved stateData
	if err := dirs.load(stateFile, &saved); err != nil {
		t.Fatalf("load state.dat: %v", err)
	}
	if saved.Pending != nil || saved.PendingBinding != "" || saved.Retry != 0 || saved.LastState != "rejected" {
		t.Fatalf("expected cleared pending in state.dat, got %+v", saved)
	}

	// Once clock recovers, next sync succeeds immediately.
	family.usageStatus = 0
	st = dirs.syncRun(true)
	if st.State != "sent" || st.Pending || len(family.uploads) != 1 {
		t.Fatalf("expected immediate recovery once 400 clears, got %+v uploads=%d", st, len(family.uploads))
	}
}

func TestUsageTransientErrorsKeepOfflineQueueAndBackoff(t *testing.T) {
	cases := []struct {
		name   string
		status int
		drop   bool
	}{
		{name: "http_500", status: http.StatusInternalServerError},
		{name: "http_429", status: http.StatusTooManyRequests},
		{name: "http_408", status: http.StatusRequestTimeout},
		{name: "http_404", status: http.StatusNotFound},
		{name: "http_405", status: http.StatusMethodNotAllowed},
		{name: "network_disconnect", drop: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			family, _, dirs := setupSyncFixture(t, now)
			family.mu.Lock()
			family.usageStatus = tc.status
			family.dropUsage = tc.drop
			family.mu.Unlock()

			st := dirs.syncRun(true)
			if st.State != "offline" || !st.Pending || st.Retry != 15000 {
				t.Fatalf("first transient failure did not queue offline with 15s backoff: %+v", st)
			}
			st = dirs.syncRun(true)
			if st.State != "offline" || !st.Pending || st.Retry != 30000 {
				t.Fatalf("second transient failure did not double backoff to 30s: %+v", st)
			}
			var saved stateData
			if err := dirs.load(stateFile, &saved); err != nil || saved.Pending == nil {
				t.Fatalf("expected pending snapshot persisted during transient failure, err=%v saved=%+v", err, saved)
			}

			family.mu.Lock()
			family.usageStatus = 0
			family.dropUsage = false
			family.mu.Unlock()
			st = dirs.syncRun(true)
			if st.State != "sent" || st.Pending || st.Retry != 0 || len(family.uploads) != 1 {
				t.Fatalf("pending snapshot did not flush after recovery: %+v uploads=%d", st, len(family.uploads))
			}
		})
	}
}

func TestPolicyHelloRejectedFallback(t *testing.T) {
	now := time.Now()
	permit := testPermit(now)
	upload := strings.Repeat("b", 64)

	runCase := func(t *testing.T, acceptRejected bool, wantStates []string) {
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
			if hello.State == rejected.Error() && !acceptRejected {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			if hello.State != "" && hello.State != rejected.Error() {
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
		plan, err := member.policy(t.Context(), clientKind, version, rejected.Error())
		if err != nil || plan.IntervalSeconds != 300 || !plan.UploadAllowed {
			t.Fatalf("policy negotiation failed: err=%v plan=%+v", err, plan)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(states) != len(wantStates) {
			t.Fatalf("policy states = %v, want %v", states, wantStates)
		}
		for i := range wantStates {
			if states[i] != wantStates[i] {
				t.Fatalf("policy states[%d] = %q, want %q (all=%v)", i, states[i], wantStates[i], states)
			}
		}
	}

	t.Run("legacy_server_falls_back_to_empty_state", func(t *testing.T) {
		runCase(t, false, []string{"rejected", ""})
	})
	t.Run("upgraded_server_accepts_rejected_directly", func(t *testing.T) {
		runCase(t, true, []string{"rejected"})
	})
}

func TestParseUsageEmailValidation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	grant := testPermit(now)
	reset := now.Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)

	buildDoc := func(topEmail, dataEmail string) []byte {
		topField := ""
		if topEmail != "" {
			topField = `"email":"` + topEmail + `",`
		}
		dataField := ""
		if dataEmail != "" {
			dataField = `"email":"` + dataEmail + `",`
		}
		return []byte(`{"status":"SUCCESS",` + topField + `"command":{"name":"usage","data":{` + dataField + `"groups":[{"name":"Gemini Models","description":"Gemini Neon","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.5,"reset_time":"` + reset + `"}]}]}}}`)
	}

	rejectCases := []struct {
		name      string
		topEmail  string
		dataEmail string
	}{
		{name: "top_mismatch", topEmail: "other@example.invalid", dataEmail: ""},
		{name: "data_mismatch", topEmail: "", dataEmail: "other@example.invalid"},
		{name: "top_matches_data_mismatches", topEmail: account, dataEmail: "other@example.invalid"},
		{name: "top_mismatches_data_matches", topEmail: "other@example.invalid", dataEmail: account},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			raw := buildDoc(tc.topEmail, tc.dataEmail)
			if readings, err := parseUsageWithReason(raw, account, grant, now.UnixMilli()); !errors.Is(err, quotaEmailMismatch) || len(readings) != 0 {
				t.Fatalf("parseUsageWithReason(%s) = (%+v, %v), want (nil, quotaEmailMismatch)", tc.name, readings, err)
			}
			if local := parseLocalUsage(raw, account, grant, now.UnixMilli()); local != nil {
				t.Fatalf("parseLocalUsage(%s) = %+v, want nil", tc.name, local)
			}
		})
	}

	acceptCases := []struct {
		name      string
		topEmail  string
		dataEmail string
	}{
		{name: "both_empty_real_agy_output", topEmail: "", dataEmail: ""},
		{name: "both_whitespace", topEmail: "   ", dataEmail: `\t `},
		{name: "top_only_matches", topEmail: account, dataEmail: ""},
		{name: "data_only_matches", topEmail: "", dataEmail: account},
		{name: "both_match_case_insensitive", topEmail: strings.ToUpper(account), dataEmail: " " + account + " "},
	}
	for _, tc := range acceptCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			raw := buildDoc(tc.topEmail, tc.dataEmail)
			readings, err := parseUsageWithReason(raw, account, grant, now.UnixMilli())
			if err != nil || len(readings) != 1 {
				t.Fatalf("parseUsageWithReason(%s) = (%+v, %v), want 1 reading and nil err", tc.name, readings, err)
			}
			local := parseLocalUsage(raw, account, grant, now.UnixMilli())
			if len(local) != 1 {
				t.Fatalf("parseLocalUsage(%s) = %+v, want 1 local reading", tc.name, local)
			}
		})
	}
}

func TestDecodeResponseForwardCompatAndRejectsMalformed(t *testing.T) {
	type samplePayload struct {
		Name  string `json:"name"`
		Count int    `json:"count,omitempty"`
	}

	var got samplePayload
	if !decodeResponse([]byte(`{"name":"Alice","count":2,"futureField":{"nested":[1,2,3]},"extraFlag":true}`), &got) {
		t.Fatal("decodeResponse rejected valid JSON with unknown future fields")
	}
	if got.Name != "Alice" || got.Count != 2 {
		t.Fatalf("unexpected decoded payload: %+v", got)
	}

	var padded samplePayload
	if !decodeResponse([]byte("  \n{\"name\":\"Bob\",\"extra\":1}\t\n "), &padded) || padded.Name != "Bob" {
		t.Fatalf("decodeResponse rejected valid JSON with surrounding whitespace: %+v", padded)
	}

	malformed := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace_only", raw: "   \n\t "},
		{name: "truncated_object", raw: `{"name":"Alice"`},
		{name: "non_object_array", raw: `["Alice",2]`},
		{name: "non_object_string", raw: `"Alice"`},
		{name: "non_object_number", raw: `42`},
		{name: "trailing_garbage", raw: `{"name":"Alice"} garbage`},
		{name: "concatenated_objects", raw: `{"name":"Alice"}{"name":"Bob"}`},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			var target samplePayload
			if decodeResponse([]byte(tc.raw), &target) {
				t.Fatalf("decodeResponse unexpectedly accepted %s payload: %q -> %+v", tc.name, tc.raw, target)
			}
		})
	}
}

func TestServerResponseForwardCompatibilityContract(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	effectiveSince := now.Add(-48 * time.Hour).UnixMilli()
	secret := strings.Repeat("a", 64)
	upload := strings.Repeat("b", 64)
	grant := testPermit(now)

	type mode string
	const (
		modeValidWithUnknown mode = "valid_unknown"
		modeTrailingGarbage  mode = "trailing_garbage"
		modeTruncated        mode = "truncated"
		modeWrongContentType mode = "wrong_ct"
		modeMissingGroup     mode = "missing_group"
		modeBadInterval      mode = "bad_interval"
		modeOversized        mode = "oversized"
	)

	var mu sync.Mutex
	currentMode := modeValidWithUnknown
	setMode := func(m mode) {
		mu.Lock()
		currentMode = m
		mu.Unlock()
	}

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		mu.Lock()
		m := currentMode
		mu.Unlock()

		switch req.URL.Path {
		case "/v1/redeem":
			if m == modeTrailingGarbage {
				_, _ = rw.Write([]byte(`{"upload":"` + upload + `"} trailing`))
				return
			}
			payload := map[string]any{
				"upload": upload,
				"permit": map[string]any{
					"salt":             grant.Salt,
					"code":             grant.Code,
					"from":             grant.From,
					"until":            grant.Until,
					"fullLedger":       grant.FullLedger,
					"futurePermitFlag": true,
				},
				"futureRedeemMeta": map[string]any{"schema": "v2"},
			}
			_ = json.NewEncoder(rw).Encode(payload)

		case "/v1/check":
			if req.Header.Get("Accept") == reportMediaType {
				if m == modeWrongContentType {
					rw.Header().Set("Content-Type", "application/json")
					_, _ = rw.Write([]byte(`{"group":"G","now":1,"members":[{"name":"Alice","usage":[]}]}`))
					return
				}
				rw.Header().Set("Content-Type", reportMediaType)
				switch m {
				case modeTrailingGarbage:
					_, _ = rw.Write([]byte(`{"group":"G","now":1,"members":[{"name":"Alice","usage":[]}]} trailing`))
					return
				case modeTruncated:
					_, _ = rw.Write([]byte(`{"group":"G","now":1,"members":[{"name":"Alice"`))
					return
				case modeOversized:
					// Exceeds the 1 MiB response body limit.
					_, _ = rw.Write([]byte(`{"group":"` + strings.Repeat("x", (1<<20)+64) + `"}`))
					return
				case modeMissingGroup:
					_ = json.NewEncoder(rw).Encode(map[string]any{
						"group":   "",
						"now":     now.UnixMilli(),
						"members": []any{map[string]any{"name": "Alice", "usage": []any{}}},
					})
					return
				}
				used := 25.5
				payload := map[string]any{
					"group":              "ContractGroup",
					"now":                now.UnixMilli(),
					"uploadAllowed":      true,
					"futureReportBanner": "ok",
					"pools": []any{
						map[string]any{
							"name":            "Gemini",
							"read":            now.Add(-time.Minute).UnixMilli(),
							"reset":           reset,
							"used":            used,
							"futurePoolField": 99,
						},
					},
					"members": []any{
						map[string]any{
							"name":                "Alice",
							"you":                 true,
							"deviceCount":         3,
							"effectiveUsageSince": effectiveSince,
							"futureMemberMeta":    map[string]any{"tier": "pro"},
							"usage": []any{
								map[string]any{
									"pool":           "Gemini",
									"at":             now.UnixMilli(),
									"input":          12.5,
									"output":         7.5,
									"cache":          1.25,
									"deviceCount":    2,
									"futureUsageTag": "v2",
								},
							},
						},
					},
					"limits": map[string]any{
						"Gemini": map[string]any{
							"reset":            reset,
							"capacityX":        20,
							"futureLimitField": true,
						},
					},
				}
				_ = json.NewEncoder(rw).Encode(payload)
				return
			}
			// Permit mode on /v1/check
			if m == modeTrailingGarbage {
				_, _ = rw.Write([]byte(`{"salt":"` + grant.Salt + `"} garbage`))
				return
			}
			payload := map[string]any{
				"salt":              grant.Salt,
				"code":              grant.Code,
				"from":              grant.From,
				"until":             grant.Until,
				"fullLedger":        grant.FullLedger,
				"futureCheckNotice": "hello",
			}
			_ = json.NewEncoder(rw).Encode(payload)

		case "/v1/policy":
			switch m {
			case modeTrailingGarbage:
				_, _ = rw.Write([]byte(`{"intervalSeconds":300,"uploadAllowed":true} garbage`))
				return
			case modeTruncated:
				_, _ = rw.Write([]byte(`{"intervalSeconds":300`))
				return
			case modeBadInterval:
				_ = json.NewEncoder(rw).Encode(map[string]any{
					"intervalSeconds": 10,
					"uploadAllowed":   true,
					"futurePolicyKey": "ignored",
				})
				return
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"intervalSeconds":   300,
				"uploadAllowed":     true,
				"futurePolicyField": map[string]any{"rollout": 100},
			})

		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// 1. /v1/redeem with unknown fields succeeds.
	member := membership{Server: server.URL, Scope: scope{CLI: true}}
	if err := member.redeem(t.Context(), secret+grant.Code, account); err != nil {
		t.Fatalf("redeem with unknown fields failed: %v", err)
	}
	if member.Upload != upload || member.Permit != grant {
		t.Fatalf("unexpected redeemed membership: %+v", member)
	}

	// 2. /v1/check (permit) with unknown fields succeeds.
	if err := member.check(t.Context()); err != nil {
		t.Fatalf("check permit with unknown fields failed: %v", err)
	}

	// 3. /v1/check (standard report) with unknown fields + deviceCount succeeds.
	rep, err := member.report(t.Context())
	if err != nil {
		t.Fatalf("report with unknown fields failed: %v", err)
	}
	if rep.Group != "ContractGroup" || len(rep.Members) != 1 || len(rep.Members[0].Usage) != 1 {
		t.Fatalf("unexpected report shape: %+v", rep)
	}
	if rep.Members[0].DeviceCount != 3 {
		t.Fatalf("memberRow.DeviceCount not decoded: got %d, want 3", rep.Members[0].DeviceCount)
	}
	if rep.Members[0].Usage[0].DeviceCount != 2 {
		t.Fatalf("memberUse.DeviceCount not decoded: got %d, want 2", rep.Members[0].Usage[0].DeviceCount)
	}

	// 4. /v1/check (panel report) with unknown fields + deviceCount succeeds.
	panelRep, err := member.panelReport(t.Context())
	if err != nil {
		t.Fatalf("panelReport with unknown fields failed: %v", err)
	}
	if panelRep.Members[0].DeviceCount != 3 ||
		panelRep.Members[0].Usage[0].DeviceCount != 2 || panelRep.Limits["Gemini"].CapacityX != 20 {
		t.Fatalf("unexpected panelReport decoded fields: %+v", panelRep)
	}

	// 5. /v1/policy with unknown fields succeeds.
	pol, err := member.policy(t.Context(), clientKind, version, "")
	if err != nil || pol.IntervalSeconds != 300 || !pol.UploadAllowed {
		t.Fatalf("policy with unknown fields failed: err=%v pol=%+v", err, pol)
	}

	// 6. Zero values for DeviceCount are omitted via omitempty.
	zeroRow := memberRow{Name: "Zero", Usage: []memberUse{{Pool: "Gemini", At: now.UnixMilli()}}}
	marshaled, err := json.Marshal(zeroRow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "deviceCount") {
		t.Fatalf("zero optional fields should be omitted on marshal: %s", marshaled)
	}

	// 7. Fail-closed checks: trailing garbage, truncation, wrong media type, oversized body, invalid business fields.
	setMode(modeTrailingGarbage)
	if err := member.redeem(t.Context(), secret+grant.Code, account); !errors.Is(err, offline) {
		t.Fatalf("redeem trailing garbage: got %v, want offline", err)
	}
	if err := member.check(t.Context()); !errors.Is(err, offline) {
		t.Fatalf("check permit trailing garbage: got %v, want offline", err)
	}
	if _, err := member.reportOnce(t.Context()); !errors.Is(err, offline) {
		t.Fatalf("reportOnce trailing garbage: got %v, want offline", err)
	}
	if _, err := member.panelReportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("panelReportOnce trailing garbage: got %v, want reportUnavailable", err)
	}
	if _, err := member.policy(t.Context(), clientKind, version, ""); !errors.Is(err, offline) {
		t.Fatalf("policy trailing garbage: got %v, want offline", err)
	}

	setMode(modeTruncated)
	if _, err := member.panelReportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("panelReportOnce truncated: got %v, want reportUnavailable", err)
	}
	if _, err := member.policy(t.Context(), clientKind, version, ""); !errors.Is(err, offline) {
		t.Fatalf("policy truncated: got %v, want offline", err)
	}

	setMode(modeWrongContentType)
	if _, err := member.reportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("reportOnce wrong media type: got %v, want reportUnavailable", err)
	}
	if _, err := member.panelReportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("panelReportOnce wrong media type: got %v, want reportUnavailable", err)
	}

	setMode(modeOversized)
	if _, err := member.panelReportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("panelReportOnce oversized: got %v, want reportUnavailable", err)
	}

	setMode(modeMissingGroup)
	if _, err := member.reportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("reportOnce missing group: got %v, want reportUnavailable", err)
	}
	if _, err := member.panelReportOnce(t.Context()); !errors.Is(err, reportUnavailable) {
		t.Fatalf("panelReportOnce missing group: got %v, want reportUnavailable", err)
	}

	setMode(modeBadInterval)
	if _, err := member.policy(t.Context(), clientKind, version, ""); !errors.Is(err, offline) {
		t.Fatalf("policy out-of-range interval: got %v, want offline", err)
	}
}

func TestStrictLocalAndMCPBoundariesRejectUnknownFields(t *testing.T) {
	dirs := testPaths(t)

	// 1. Local persistence (local_unix.go / local_windows.go) decodes forward-compatibly
	// by ignoring unknown future fields while still validating JSON object structure.
	if err := dirs.save(stateFile, map[string]any{
		"last":               "sent",
		"interval":           300,
		"unknownFutureField": "ignored-forward-compat",
	}); err != nil {
		t.Fatalf("save forward-compat state: %v", err)
	}
	var loaded stateData
	if err := dirs.load(stateFile, &loaded); err != nil || loaded.LastState != "sent" || loaded.Interval != 300 {
		t.Fatalf("local load failed on forward-compat unknown field: err=%v loaded=%+v", err, loaded)
	}

	// Valid local state still loads cleanly.
	if err := dirs.save(stateFile, stateData{LastState: "sent", Interval: 300}); err != nil {
		t.Fatalf("save valid state: %v", err)
	}
	loaded = stateData{}
	if err := dirs.load(stateFile, &loaded); err != nil || loaded.LastState != "sent" || loaded.Interval != 300 {
		t.Fatalf("valid local state failed to load: err=%v loaded=%+v", err, loaded)
	}

	// 2. MCP family_panel_action must still reject unknown arguments via strict().
	session := newPanelSession(dirs)
	badReq := rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"status","unknownArg":true}}`),
	}
	if res, rpcErr := session.handlePanelRPC(badReq); rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("expected -32602 for unknown MCP argument, got res=%+v err=%+v", res, rpcErr)
	}

	// Valid MCP family_panel_action arguments still succeed.
	goodReq := rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"status"}}`),
	}
	if _, rpcErr := session.handlePanelRPC(goodReq); rpcErr != nil {
		t.Fatalf("valid MCP family_panel_action rejected: %+v", rpcErr)
	}
}

func TestStalePendingFlushContinuesCurrentCollection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family, _, dirs := setupSyncFixture(t, now)
	slotKey := loginSlotKey(account)

	// Queue a pending snapshot on offline failure.
	family.mu.Lock()
	family.fail = true
	family.mu.Unlock()
	if st := dirs.syncRun(true); st.State != "offline" || !st.Pending {
		t.Fatalf("expected offline with pending snapshot, got %+v", st)
	}

	saved, _, err := dirs.loadSlotState(slotKey, false)
	if err != nil || saved.Pending == nil || saved.PendingBinding == "" {
		t.Fatalf("expected Pending and PendingBinding persisted, err=%v saved=%+v", err, saved)
	}

	// Age the pending snapshot beyond one Interval (300s) so it is stale.
	agedAt := now.Add(-10 * time.Minute).UnixMilli()
	saved.Pending.At = agedAt
	for i := range saved.Pending.Windows {
		saved.Pending.Windows[i].Read = agedAt
		if saved.Pending.Windows[i].Last > agedAt {
			saved.Pending.Windows[i].Last = agedAt
		}
	}
	if err := dirs.saveSlotState(slotKey, saved, false); err != nil {
		t.Fatalf("saveSlotState aged pending: %v", err)
	}

	// Add a new call so current-cycle collection produces strictly higher spend
	// and remove personal.dat to verify it gets refreshed after flushing stale pending.
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "response-00001", "response-stale-00002")
	writeStep(t, cli, "conv-stale-2", "response-stale-00002", "gemini-4-carbon", now.Add(-2*time.Minute), tokens{Input: 200000, Output: 50000})
	_ = os.Remove(filepath.Join(dirs.data, personalFile))

	family.mu.Lock()
	family.fail = false
	family.mu.Unlock()

	st := dirs.syncRun(true)
	if st.State != "sent" || st.Pending || st.Retry != 0 {
		t.Fatalf("expected stale pending flush + current sync to succeed, got %+v", st)
	}
	family.mu.Lock()
	uploads := append([]snapshot(nil), family.uploads...)
	family.mu.Unlock()
	if len(uploads) != 2 {
		t.Fatalf("expected 2 uploads (flushed stale pending + fresh current cycle), got %d", len(uploads))
	}
	if uploads[1].Windows[0].total() <= uploads[0].Windows[0].total() {
		t.Fatalf("expected second upload to include newly collected call: first=%.4f second=%.4f",
			uploads[0].Windows[0].total(), uploads[1].Windows[0].total())
	}
	if _, err := os.Stat(filepath.Join(dirs.data, personalFile)); err != nil {
		t.Fatalf("expected personal.dat refreshed after stale pending flush: %v", err)
	}
}

func TestStalePendingFlushDoesNotReuploadWhenCurrentCollectionFails(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family, _, dirs := setupSyncFixture(t, now)
	slotKey := loginSlotKey(account)

	family.mu.Lock()
	family.fail = true
	family.mu.Unlock()
	if st := dirs.syncRun(true); st.State != "offline" || !st.Pending {
		t.Fatalf("expected offline with pending snapshot, got %+v", st)
	}

	saved, _, err := dirs.loadSlotState(slotKey, false)
	if err != nil || saved.Pending == nil {
		t.Fatalf("expected pending snapshot on disk, err=%v", err)
	}
	agedAt := now.Add(-10 * time.Minute).UnixMilli()
	saved.Pending.At = agedAt
	for i := range saved.Pending.Windows {
		saved.Pending.Windows[i].Read = agedAt
		if saved.Pending.Windows[i].Last > agedAt {
			saved.Pending.Windows[i].Last = agedAt
		}
	}
	if err := dirs.saveSlotState(slotKey, saved, false); err != nil {
		t.Fatalf("saveSlotState aged pending: %v", err)
	}

	// Remove CLI evidence and verified-calls so current-cycle collection fails with
	// noEvidence immediately after the stale pending snapshot is flushed.
	cliConvDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli", "conversations")
	if entries, rdErr := os.ReadDir(cliConvDir); rdErr == nil {
		for _, entry := range entries {
			_ = os.RemoveAll(filepath.Join(cliConvDir, entry.Name()))
		}
	}
	_ = os.Remove(filepath.Join(dirs.data, verifiedCallsFile))

	family.mu.Lock()
	family.fail = false
	family.mu.Unlock()

	st := dirs.syncRun(true)
	if st.State != noEvidence.Error() || st.Pending {
		t.Fatalf("expected noEvidence with Pending cleared after stale flush, got %+v", st)
	}
	family.mu.Lock()
	uploadCount1 := len(family.uploads)
	family.mu.Unlock()
	if uploadCount1 != 1 {
		t.Fatalf("expected 1 upload (stale pending flush), got %d", uploadCount1)
	}
	onDisk, _, err := dirs.loadSlotState(slotKey, false)
	if err != nil || onDisk.Pending != nil || onDisk.PendingBinding != "" {
		t.Fatalf("expected Pending/PendingBinding cleared on disk after stale flush, err=%v saved=%+v", err, onDisk)
	}

	// A subsequent sync while quota is still unavailable must NOT re-upload the flushed pending snapshot.
	_ = dirs.syncRun(true)
	family.mu.Lock()
	uploadCount2 := len(family.uploads)
	family.mu.Unlock()
	if uploadCount2 != 1 {
		t.Fatalf("flushed stale pending snapshot was re-uploaded: uploads=%d", uploadCount2)
	}
}

func TestNoEvidenceWithSkipsPreservesExistingPersonalCache(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	family, _, dirs := setupSyncFixture(t, now)

	if st := dirs.syncRun(true); st.State != "sent" || len(family.uploads) != 1 {
		t.Fatalf("initial sync failed: %+v uploads=%d", st, len(family.uploads))
	}
	before := dirs.panelStatus().Personal
	if len(before) == 0 || len(before[0].Buckets) == 0 {
		t.Fatalf("expected populated personal.dat after initial sync, got %+v", before)
	}

	// Simulate transient scan failure: remove valid DB & verified-calls ledger and
	// leave a corrupted conversation DB so evidenceWithConflicts reports skips > 0
	// and collect returns noEvidence.
	cliConvDir := filepath.Join(dirs.home, ".gemini", "antigravity-cli", "conversations")
	entries, err := os.ReadDir(cliConvDir)
	if err != nil {
		t.Fatalf("ReadDir conversations: %v", err)
	}
	for _, entry := range entries {
		_ = os.RemoveAll(filepath.Join(cliConvDir, entry.Name()))
	}
	if err := os.WriteFile(filepath.Join(cliConvDir, "corrupt.db"), []byte("not-a-valid-sqlite-database"), 0600); err != nil {
		t.Fatalf("write corrupt db: %v", err)
	}
	_ = os.Remove(filepath.Join(dirs.data, verifiedCallsFile))

	st := dirs.syncRun(true)
	if st.State != noEvidence.Error() {
		t.Fatalf("expected noEvidence state, got %+v", st)
	}
	if len(st.Skipped) == 0 {
		t.Fatalf("expected non-empty Skipped diagnostics for corrupt DB, got %+v", st.Skipped)
	}

	after := dirs.panelStatus().Personal
	if len(after) == 0 || len(after[0].Buckets) == 0 {
		t.Fatalf("existing personal.dat was wiped during noEvidence with skips=%+v: after=%+v", st.Skipped, after)
	}
}
