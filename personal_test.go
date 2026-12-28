package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func joinedPanel(test *testing.T, now time.Time) (paths, membership, *fakeFamily) {
	test.Helper()
	dirs := testPaths(test)
	stubIdentity(test, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
		test.Fatal(err)
	}
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		test.Fatal(err)
	}
	cacheQuota(test, dirs, now)
	return dirs, member, family
}

func TestPersonalPanelVerifiedCalls(test *testing.T) {
	now := time.Now()
	dirs, member, family := joinedPanel(test, now)
	base := now.Truncate(5 * time.Minute).Add(-15 * time.Minute)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "response-first", "response-second", "response-third", "response-fourth", "response-clash")
	first := tokens{Input: 100, Output: 10, Read: 1000}
	for _, database := range []string{"private-chat", "copy"} {
		writeStep(test, cli, database, "response-first", "gemini-4-neon-d", base, first)
	}
	writeStep(test, cli, "private-chat", "response-second", "gemini-4-neon-high", base.Add(299*time.Second), tokens{Input: 60, Output: 9, Read: 3000})
	writeStep(test, cli, "private-chat", "response-third", "gemini-helium", base, first)
	writeStep(test, cli, "private-chat", "response-fourth", "gemini-4-neon-d", base.Add(5*time.Minute), first)
	writeStep(test, cli, "private-chat", "response-orphan", "gemini-4-neon-d", base, first)
	writeStep(test, cli, "private-chat", "response-clash", "gemini-4-neon-d", base, first)
	writeStep(test, cli, "copy", "response-clash", "gemini-4-neon-d", base, tokens{Input: 5000})
	other := filepath.Join(dirs.home, ".gemini", "antigravity-acp")
	writeLog(test, other, "other@example.invalid", "response-wrong")
	writeStep(test, other, "other", "response-wrong", "gemini-4-neon-d", base, first)
	if status := dirs.syncRun(false); status.State != "sent" || status.Skipped["conflicting-duplicate"] != 1 {
		test.Fatalf("initial sync %+v", status)
	}
	result := dirs.panelStatus()
	if len(result.Personal) != 1 || result.Report == nil || len(result.Report.Pools) != 1 {
		test.Fatalf("missing detail %+v", result)
	}
	series := result.Personal[0]
	if limit := result.Limits[series.Pool]; limit.Reset != series.Reset || limit.CapacityX != 20 {
		test.Fatal("panel missing the capacity for this reset window")
	}
	if series.Pool != "Gemini" || series.Reset != result.Report.Pools[0].Reset || series.Start != series.Reset-week || !series.Partial || len(series.Buckets) != 3 {
		test.Fatalf("unexpected window %+v", series)
	}
	early, combined, late := series.Buckets[0], series.Buckets[1], series.Buckets[2]
	if early.Model != "gemini-4-helium" || early.At != base.UnixMilli() || early.Requests != 1 ||
		combined.Model != "gemini-4-neon" || combined.At != early.At || combined.Requests != 2 ||
		combined.Input != 160 || combined.Output != 19 || combined.Cache != 4000 || math.Abs(combined.USD-.001365) > 1e-12 ||
		late.At != base.Add(5*time.Minute).UnixMilli() || late.Requests != 1 || late.Input != first.Input {
		test.Fatalf("incorrect buckets %+v", series.Buckets)
	}
	if math.Abs(early.USD+combined.USD+late.USD-result.Report.Members[1].Usage[0].total()) > 1e-12 {
		test.Fatal("personal and uploaded costs diverged")
	}
	again := dirs.panelAction(panelAction{Op: "sync"})
	if !reflect.DeepEqual(result.Personal, again.Personal) || len(family.uploads) != 2 {
		test.Fatal("repeating the same sync changed the totals")
	}
	wire, err := json.Marshal(family.uploads)
	if err != nil || bytes.Contains(wire, []byte("personal")) || bytes.Contains(wire, []byte(`"requests"`)) {
		test.Fatal("personal data reached the upload")
	}
	if len(family.uploads) == 0 || len(family.uploads[0].Windows) == 0 || len(family.uploads[0].Windows[0].Buckets) == 0 {
		test.Fatal("expected 30-minute aggregated usage buckets in upload")
	}
	for _, b := range family.uploads[0].Windows[0].Buckets {
		if b.At%bucketSeconds != 0 || b.total() <= 0 {
			test.Fatalf("invalid uploaded bucket: %+v", b)
		}
	}
	command, err := json.Marshal(dirs.readReport(false).commandReport)
	if err != nil || bytes.Contains(command, []byte("personal")) {
		test.Fatal("command report exposed personal data")
	}
	var output bytes.Buffer
	servePanel(dirs, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"family_panel_action","arguments":{"op":"status"}}}`), &output)
	var response struct {
		Result struct {
			StructuredContent panelResult `json:"structuredContent"`
		}
	}
	if json.Unmarshal(output.Bytes(), &response) != nil || !reflect.DeepEqual(response.Result.StructuredContent.Personal, again.Personal) {
		test.Fatal("MCP panel response lost the local series")
	}
	for _, forbidden := range []string{account, member.Upload, member.Permit.Salt, "private-chat", "response-", dirs.home, "binding"} {
		if strings.Contains(output.String(), forbidden) {
			test.Fatal("sensitive data in panel response")
		}
	}
	if len(family.uploads) != 2 {
		test.Fatal("status caused an upload")
	}
}

func TestPersonalTokenSemanticsAndHistory(test *testing.T) {
	dirs := testPaths(test)
	now := time.UnixMilli(1800000000000)
	grant := testPermit(now)
	grant.FullLedger = true
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	start := reset - week
	grant.HistoryFrom = start - 1
	member := membership{redemption: redemption{Permit: grant}, Scope: scope{CLI: true}}
	usage := varintField(2, 8)
	usage = append(usage, varintField(3, 13)...)
	usage = append(usage, varintField(4, 4)...)
	usage = append(usage, varintField(5, 100)...)
	usage = append(usage, varintField(10, 9)...)
	usage = append(usage, field(11, []byte("response-priced"))...)
	raw := field(1, varintField(1, uint64(start/1000)))
	row, _, valid := step(append(raw, field(9, usage)...))
	if !valid {
		test.Fatal("invalid usage fixture")
	}
	row.Model = "claude-opus-4-8"
	pool := reading{Pool: "Claude", Read: now.UnixMilli(), Reset: reset, Models: []string{row.Model, "claude-missing"}}
	calls := map[string]call{row.ID: row}
	for key, stamp := range map[string]int64{"previous": start - 1, "future": now.UnixMilli() + 1, "next": reset} {
		calls[key] = call{Model: row.Model, At: time.UnixMilli(stamp), tokens: tokens{Input: 1000000}}
	}
	snapshot, saved, err := dirs.collect(member, account, []reading{pool}, calls, dirs.loadBook(member), now)
	if err != nil || len(saved.Samples) != 1 || len(saved.Samples[0].Buckets) != 1 || saved.Samples[0].Partial {
		test.Fatalf("full history missing %v %+v", err, saved)
	}
	bucket := saved.Samples[0].Buckets[0]
	if bucket.At != start || bucket.Requests != 1 || bucket.Input != 8 || bucket.Output != 13 || bucket.Cache != 104 ||
		math.Abs(bucket.USD-.00044) > 1e-12 || math.Abs(bucket.USD-snapshot.Windows[0].total()) > 1e-12 {
		test.Fatalf("cache reads, writes or reasoning counted incorrectly %+v", bucket)
	}
	member.Permit.HistoryFrom = 0
	if _, saved, err := dirs.collect(member, account, []reading{pool}, calls, dirs.loadBook(member), now); err != noEvidence || len(saved.Samples[0].Buckets) != 0 {
		test.Fatal("included unapproved history")
	}
	calls["unknown"] = call{Model: "claude-missing", At: now, tokens: tokens{Input: 40, Output: 12, Read: 5}}
	snapshot, saved, err = dirs.collect(member, account, []reading{pool}, calls, dirs.loadBook(member), now)
	if err != nil || snapshot.Windows[0].Unpriced != 1 || !saved.Samples[0].Partial || len(saved.Samples[0].Buckets) != 1 {
		test.Fatal("unpriced call lost its coverage warning")
	}
	if got := saved.Samples[0].Buckets[0]; got.Input != 40 || got.Output != 12 || got.Cache != 5 || got.Requests != 1 || got.USD != 0 {
		test.Fatalf("unpriced usage %+v", got)
	}
	wantBucketAt := now.Unix() - (now.Unix() % bucketSeconds)
	if len(snapshot.Windows[0].Buckets) != 1 {
		test.Fatalf("expected 1 unpriced usage bucket, got %+v", snapshot.Windows[0].Buckets)
	}
	if got := snapshot.Windows[0].Buckets[0]; got.At != wantBucketAt || got.InputTokens != 40 || got.OutputTokens != 12 || got.CacheTokens != 5 ||
		got.Input != 0 || got.Output != 0 || got.Cache != 0 || got.total() != 0 {
		test.Fatalf("unpriced window bucket %+v", got)
	}
	if !snapshotValid(snapshot) {
		test.Fatalf("unpriced snapshot failed validation: %+v", snapshot)
	}
	ambiguous := pool
	ambiguous.Pool = "Claude & GPT"
	ambiguousSnap, saved, err := dirs.collect(member, account, []reading{pool, ambiguous}, calls, dirs.loadBook(member), now)
	if err != nil || len(saved.Samples[0].Buckets)+len(saved.Samples[1].Buckets) != 0 {
		test.Fatalf("ambiguous model attributed to a pool: err=%v saved=%+v", err, saved)
	}
	if len(ambiguousSnap.Windows) != 2 {
		test.Fatalf("expected 2 overlap windows for ambiguous model, got %+v", ambiguousSnap.Windows)
	}
	for _, w := range ambiguousSnap.Windows {
		if !w.Overlap || !w.Incomplete || w.Last != 0 || w.total() != 0 || w.Unpriced != 0 || len(w.Buckets) != 0 {
			test.Fatalf("unexpected ambiguous window: %+v", w)
		}
	}
	if sanitized, ok := sanitizeSnapshotForUpload(ambiguousSnap); !ok || !snapshotValid(sanitized) {
		test.Fatalf("ambiguous overlap snapshot failed validation: %+v", ambiguousSnap)
	}
}

func TestPersonalMissingAndIdlePools(test *testing.T) {
	now := time.Now()
	dirs, member, family := joinedPanel(test, now)
	reset := now.Add(3 * 24 * time.Hour).Truncate(time.Second).UnixMilli()
	doc := strings.NewReplacer(`"3p-5h"`, `"3p-weekly"`, `"window":"5h"`, `"window":"weekly","reset_time":`+strconv.FormatInt(reset, 10)).Replace(string(quotaDocument(now)))
	cacheQuotaDocument(test, dirs, now, []byte(doc))
	if status := dirs.syncRun(false); status.State != noEvidence.Error() || len(family.uploads) != 0 {
		test.Fatalf("idle sync reported fabricated usage %+v", status)
	}
	result := dirs.panelStatus()
	if result.Personal == nil || len(result.Personal) != 0 || result.Report == nil || len(result.Report.Pools) != 2 || len(result.Report.Members[1].Usage) != 0 {
		test.Fatalf("expected quota but no personal usage %+v", result)
	}
	for _, pool := range result.Report.Pools {
		if pool.Used == nil || pool.Reset != reset || pool.Read != now.UnixMilli() || pool.Name == "Gemini" && *pool.Used != 50 || pool.Name == "Claude & GPT" && *pool.Used != 0 {
			test.Fatalf("idle quota %+v", pool)
		}
	}
	stale := dirs.readReport(false).Report
	dirs.personal(member, account, stale, now.Add(46*time.Minute).UnixMilli(), 300)
	if len(stale.Pools) != 0 {
		test.Fatal("stale idle reading reused as current quota")
	}
	changed := dirs.readReport(false).Report
	changed.Pools = []memberPool{{Name: "Gemini", Read: now.Add(-time.Minute).UnixMilli(), Reset: reset + 1}}
	dirs.personal(member, account, changed, time.Now().UnixMilli(), 300)
	if len(changed.Pools) != 2 || changed.Pools[0].Reset != reset+1 || changed.Pools[0].Used != nil {
		test.Fatal("idle reading crossed a reset")
	}
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "response-active")
	writeStep(test, cli, "only", "response-active", "gemini-4-neon-d", now.Add(-5*time.Minute), tokens{Input: 1})
	result = dirs.panelAction(panelAction{Op: "sync"})
	if result.Report == nil || len(result.Report.Pools) != 2 || len(result.Personal) != 1 || result.Personal[0].Pool != "Gemini" ||
		len(result.Report.Members[1].Usage) != 1 || len(family.uploads) != 1 || len(family.uploads[0].Windows) != 1 {
		test.Fatal("idle pool lost its reading or reported a zero")
	}
	if err := os.WriteFile(filepath.Join(dirs.data, personalFile), []byte("broken"), 0600); err != nil {
		test.Fatal(err)
	}
	result = dirs.panelStatus()
	if result.Report == nil || len(result.Report.Pools) != 1 || result.Personal == nil || len(result.Personal) > 0 {
		test.Fatal("unreadable cache fabricated detail or hid the family report")
	}
	if status := dirs.syncRun(false); status.State != "sent" || len(family.uploads) != 1 {
		test.Fatal("personal cache affected automatic sync")
	}
	privatePath := filepath.Join(dirs.data, personalFile)
	if err := os.Remove(privatePath); err != nil {
		test.Fatal(err)
	}
	if err := os.Mkdir(privatePath, 0700); err != nil {
		test.Fatal(err)
	}
	if status := dirs.syncRun(true); status.State != "sent" || len(family.uploads) != 2 || len(dirs.panelStatus().Personal) != 0 {
		test.Fatal("a failed private cache write disrupted reporting")
	}
}

func TestPersonalUnboundQuotaIsMissing(test *testing.T) {
	now := time.Now()
	dirs, _, family := joinedPanel(test, now)
	legacy := quotaCache{At: now.UnixMilli(), Raw: string(quotaDocument(now))}
	if err := writeJSON(filepath.Join(dirs.data, quotaCacheFile), legacy); err != nil {
		test.Fatal(err)
	}
	if result := dirs.panelAction(panelAction{Op: "sync"}); result.Local.State != "quota:no_exe" || len(result.Report.Pools) != 0 {
		test.Fatalf("used legacy quota with no owner: got state=%q pools=%d", result.Local.State, len(result.Report.Pools))
	}
	foreign := strings.Replace(legacy.Raw, `"status":"SUCCESS"`, `"status":"SUCCESS","email":"other@example.invalid"`, 1)
	cacheQuotaDocument(test, dirs, now, []byte(foreign))
	if result := dirs.panelAction(panelAction{Op: "sync"}); result.Local.State != "quota:email_mismatch" || len(result.Report.Pools) != 0 || len(family.uploads) != 0 {
		test.Fatalf("used quota explicitly owned by a different account: got state=%q pools=%d uploads=%d", result.Local.State, len(result.Report.Pools), len(family.uploads))
	}
}

func TestPersonalAuthorizationAndReset(test *testing.T) {
	now := time.Now()
	dirs, member, family := joinedPanel(test, now)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "response-auth")
	writeStep(test, cli, "only", "response-auth", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 200})
	if got := dirs.panelAction(panelAction{Op: "sync"}); len(got.Personal) != 1 {
		test.Fatal("valid detail missing")
	}
	for name, change := range map[string]func(*membership){
		"desktop only": func(other *membership) { other.Scope = scope{Desktop: true} },
		"view only":    func(other *membership) { other.Scope = scope{} },
		"new grant":    func(other *membership) { other.Permit.From++ },
		"new family":   func(other *membership) { other.Upload = strings.Repeat("f", 64) },
	} {
		test.Run(name, func(test *testing.T) {
			other := member
			change(&other)
			report := dirs.readReport(false).Report
			if got := dirs.personal(other, account, report, time.Now().UnixMilli(), 300); len(got) != 0 {
				test.Fatal("reused a different membership")
			}
			if cached := dirs.quota(test.Context(), other, account); cached.Raw != "" {
				test.Fatal("reused a different membership's quota")
			}
		})
	}
	for name, change := range map[string]func(*familyReport){
		"new reset":       func(report *familyReport) { report.Pools[0].Reset++ },
		"ended":           func(report *familyReport) { report.Now = report.Pools[0].Reset },
		"no self":         func(report *familyReport) { report.Members[1].You = false },
		"duplicate self":  func(report *familyReport) { report.Members[0].You = true },
		"view only":       func(report *familyReport) { report.Members[1].ViewOnly = true },
		"upload disabled": func(report *familyReport) { report.UploadAllowed = false },
		"other sync":      func(report *familyReport) { report.Members[1].Usage[0].At++ },
		"missing pool":    func(report *familyReport) { report.Pools = nil },
		"duplicate pool":  func(report *familyReport) { report.Pools = append(report.Pools, report.Pools[0]) },
		"duplicate usage": func(report *familyReport) {
			report.Members[1].Usage = append(report.Members[1].Usage, report.Members[1].Usage[0])
		},
	} {
		test.Run(name, func(test *testing.T) {
			report := dirs.readReport(false).Report
			change(report)
			if got := dirs.personal(member, account, report, time.Now().UnixMilli(), 300); len(got) != 0 {
				test.Fatal("wrong family report inherited personal usage")
			}
		})
	}
	for _, switchAt := range []int{1, 2} {
		reads := 0
		identitySource = func() string {
			reads++
			if reads >= switchAt {
				return "other@example.invalid"
			}
			return account
		}
		got := dirs.panelStatus()
		if got.ReportState != "identity" || got.Report != nil || got.Personal == nil || len(got.Personal) > 0 {
			test.Fatal("account switch revealed private data")
		}
	}
	identitySource = func() string { return account }
	if len(dirs.panelStatus().Personal) != 1 {
		test.Fatal("restored login lost its detail")
	}
	family.revoked = true
	if got := dirs.panelStatus(); got.Report != nil || len(got.Personal) != 0 || got.ReportState != "denied" {
		test.Fatal("revoked report revealed personal usage")
	}
}

func TestPersonalRetryAndCleanup(test *testing.T) {
	now := time.Now()
	dirs, _, family := joinedPanel(test, now)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "response-retry")
	writeStep(test, cli, "only", "response-retry", "gemini-4-neon-d", now.Add(-10*time.Minute), tokens{Input: 9})
	family.fail = true
	if status := dirs.syncRun(false); !status.Pending || status.State != "offline" || len(dirs.panelStatus().Personal) != 0 {
		test.Fatal("a pending snapshot was presented as a family receipt")
	}
	var state stateData
	if dirs.load(stateFile, &state) != nil || state.Pending == nil {
		test.Fatal("missing retry")
	}
	payload, err := json.Marshal(state.Pending)
	if err != nil || bytes.Contains(payload, []byte("personal")) || bytes.Contains(payload, []byte(`"requests"`)) {
		test.Fatal("pending upload contained local personal time series")
	}
	family.fail = false
	if err := os.Remove(filepath.Join(cli, "conversations", "only.db")); err != nil {
		test.Fatal(err)
	}
	if status := dirs.syncRun(true); status.State != "sent" || len(family.uploads) != 1 {
		test.Fatal("retry failed")
	}
	if series := dirs.panelStatus().Personal; len(series) != 1 || series[0].Buckets[0].Input != 9 {
		test.Fatal("retry or panel required another database scan")
	}
	if status := dirs.stopWithConsent(true); status.State != "off" {
		test.Fatal("stop failed")
	}
	if _, err := os.Stat(filepath.Join(dirs.data, personalFile)); !os.IsNotExist(err) {
		test.Fatal("private time series left on disk after leave")
	}
	if data, err := json.Marshal(dirs.panelStatus()); err != nil || !bytes.Contains(data, []byte(`"personal":[]`)) {
		test.Fatal("missing details should be an empty array")
	}
}

func TestPersonalBoundPreservesUpload(test *testing.T) {
	dirs := testPaths(test)
	now := time.UnixMilli(1800000000000)
	member := membership{redemption: redemption{Permit: testPermit(now)}, Scope: scope{CLI: true}}
	member.Permit.From = now.UnixMilli() - week
	pool := reading{Pool: "Gemini", Reset: now.Add(24 * time.Hour).UnixMilli(), Read: now.UnixMilli()}
	calls := make(map[string]call, maxPersonalBuckets+1)
	for index := 0; index <= maxPersonalBuckets; index++ {
		if index%1000 == 0 {
			pool.Models = append(pool.Models, "gemini-4-test-"+strconv.Itoa(index/1000))
		}
		calls[strconv.Itoa(index)] = call{
			Model: pool.Models[index/1000], At: now.Add(-time.Duration(index%1000) * 5 * time.Minute), tokens: tokens{Input: 1},
		}
	}
	report, saved, err := dirs.collect(member, account, []reading{pool}, calls, dirs.loadBook(member), now)
	if err != nil || len(report.Windows) != 1 || report.Windows[0].Unpriced != len(calls) || !snapshotValid(report) {
		test.Fatal("the panel budget changed the upload")
	}
	if len(saved.Samples) != 1 || !saved.Samples[0].Partial || len(saved.Samples[0].Buckets) > 0 {
		test.Fatal("an oversized local series must not return arbitrary partial totals")
	}
}

func TestLocalQuotaOverlayAnd5hAndUntriggered(test *testing.T) {
	now := time.Now().Truncate(time.Second)
	reset := now.Add(5 * 24 * time.Hour).UTC()
	sessReset := now.Add(2 * time.Hour).UTC()
	raw := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Hydrogen","buckets":[` +
		`{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.8967,"reset_time":"` + reset.Format(time.RFC3339) + `"},` +
		`{"id":"gemini-5h","window":"5h","remaining_fraction":0.85,"reset_time":"` + sessReset.Format(time.RFC3339) + `"}]},` +
		`{"name":"Claude and GPT models","description":"Models within this group: Claude Opus 5.5","buckets":[` +
		`{"id":"3p-weekly","window":"weekly","remaining_fraction":1},` +
		`{"id":"3p-5h","window":"5h","remaining_fraction":1}]}]}}}`)

	grant := testPermit(now)
	parsed := parseLocalUsage(raw, account, grant, now.UnixMilli())
	if len(parsed) != 2 {
		test.Fatalf("expected 2 local pools (Gemini + untriggered Claude & GPT), got %+v", parsed)
	}
	var gem, claude *localQuotaReading
	for i := range parsed {
		switch parsed[i].Pool {
		case "Gemini":
			gem = &parsed[i]
		case "Claude & GPT":
			claude = &parsed[i]
		}
	}
	if gem == nil || math.Abs(gem.Used-10.33) > 0.01 || gem.Reset != reset.UnixMilli() ||
		gem.SessionUsed == nil || math.Abs(*gem.SessionUsed-15) > 0.01 || gem.SessionReset != sessReset.UnixMilli() {
		test.Fatalf("unexpected Gemini local reading: %+v", gem)
	}
	if claude == nil || claude.Used != 0 || claude.Reset != 0 || claude.SessionUsed == nil || *claude.SessionUsed != 0 {
		test.Fatalf("unexpected Claude & GPT untriggered reading: %+v", claude)
	}

	serverUsed := 9.0
	serverRead := now.Add(-3 * time.Hour).UnixMilli()
	report := &familyReport{
		Group: "Ultra-Test",
		Now:   now.UnixMilli(),
		Pools: []memberPool{{
			Name:             "Gemini",
			Start:            reset.UnixMilli() - week,
			Reset:            reset.UnixMilli(),
			Read:             serverRead,
			Used:             &serverUsed,
			CapacityX:        20,
			Estimate:         1714.53,
			AtRead:           154.31,
			QuotaSource:      "orca",
			QuotaReadAt:      serverRead / 1000,
			LastUsageAt:      now.Add(-time.Minute).Unix(),
			QuotaBehindUsage: true,
			QuotaLagSeconds:  10740,
			Observations:     []quotaObservation{{At: serverRead, Used: 9}},
		}},
	}
	overlayLocalQuota(report, parsed, membership{Scope: scope{}}, now.UnixMilli(), now.UnixMilli())
	if len(report.Pools) != 2 {
		test.Fatalf("expected untriggered pool appended, got %d pools", len(report.Pools))
	}
	g := report.Pools[0]
	if g.Used == nil || math.Abs(*g.Used-10.33) > 0.01 || g.QuotaSource != "agy-cli" || g.QuotaBehindUsage || g.QuotaLagSeconds != 0 {
		test.Fatalf("overlay did not freshen Gemini quota: %+v", g)
	}
	if g.SessionUsed == nil || math.Abs(*g.SessionUsed-15) > 0.01 || g.SessionReset != sessReset.UnixMilli() {
		test.Fatalf("overlay did not populate 5h session quota: %+v", g)
	}
	if g.CapacityX != 20 || g.Estimate != 1714.53 || g.AtRead != 154.31 || len(g.Observations) != 1 {
		test.Fatalf("overlay clobbered server analytics: %+v", g)
	}
	// Cross-cycle mismatch guard: different reset must NOT overwrite server pool.
	mismatch := &familyReport{
		Group: "Ultra-Test",
		Now:   now.UnixMilli(),
		Pools: []memberPool{{Name: "Gemini", Reset: reset.Add(24 * time.Hour).UnixMilli(), Read: serverRead, Used: &serverUsed, QuotaSource: "orca"}},
	}
	overlayLocalQuota(mismatch, parsed, membership{Scope: scope{}}, now.UnixMilli(), now.UnixMilli())
	if *mismatch.Pools[0].Used != 9.0 || mismatch.Pools[0].QuotaSource != "orca" {
		test.Fatalf("cross-cycle local reading overwrote server pool: %+v", mismatch.Pools[0])
	}
}

func TestViewOnlyReadOnlyPersonalScan(test *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(test)
	stubIdentity(test, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		test.Fatal(err)
	}
	reset := now.Add(3 * 24 * time.Hour).Truncate(time.Second)
	rawUsage := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Hydrogen","buckets":[` +
		`{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.9,"reset_time":"` + reset.UTC().Format(time.RFC3339) + `"},` +
		`{"id":"gemini-5h","window":"5h","remaining_fraction":0.95,"reset_time":"` + now.Add(time.Hour).UTC().Format(time.RFC3339) + `"}]}]}}}`)
	prevUsage := usageSource
	usageSource = func(context.Context, paths) []byte { return rawUsage }
	test.Cleanup(func() { usageSource = prevUsage })

	base := now.Truncate(5 * time.Minute).Add(-10 * time.Minute)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "response-view-1")
	writeStep(test, cli, "view-conv", "response-view-1", "gemini-4-neon-d", base, tokens{Input: 500, Output: 120, Read: 4000})

	got := dirs.panelStatus()
	if got.Local.State != "view-only" || got.Report == nil || len(family.uploads) != 0 {
		test.Fatalf("unexpected view-only state or unexpected upload: %+v uploads=%d", got.Local, len(family.uploads))
	}
	if len(got.Report.Pools) != 1 || got.Report.Pools[0].Used == nil || math.Abs(*got.Report.Pools[0].Used-10) > 0.01 ||
		got.Report.Pools[0].SessionUsed == nil || math.Abs(*got.Report.Pools[0].SessionUsed-5) > 0.01 {
		test.Fatalf("view-only panel did not overlay live local 7d/5h quota: %+v", got.Report.Pools)
	}
	if len(got.Personal) != 1 || got.Personal[0].Pool != "Gemini" || len(got.Personal[0].Buckets) != 1 ||
		got.Personal[0].Buckets[0].Input != 500 || got.Personal[0].Buckets[0].Requests != 1 {
		test.Fatalf("view-only read-only scan missed local personal breakdown: %+v", got.Personal)
	}
	// Account switch MUST immediately hide personal data and report.
	identitySource = func() string { return "other@example.invalid" }
	switched := dirs.panelStatus()
	if switched.ReportState != "identity" || switched.Report != nil || len(switched.Personal) != 0 {
		test.Fatalf("account switch leaked view-only personal data: %+v", switched)
	}
	// Revoked membership MUST hide personal data and report.
	identitySource = func() string { return account }
	family.revoked = true
	revoked := dirs.panelStatus()
	if revoked.ReportState != "denied" || revoked.Report != nil || len(revoked.Personal) != 0 {
		test.Fatalf("revoked view-only membership leaked personal data: %+v", revoked)
	}
}

func TestScanPersonalReadOnlyEarlyReset(test *testing.T) {
	now := time.Now().Truncate(5 * time.Minute)
	dirs := testPaths(test)
	stubIdentity(test, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		test.Fatal(err)
	}
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		test.Fatal(err)
	}

	reset := now.Add(53 * time.Hour).Truncate(time.Second)
	earlyStart := now.Add(-4 * time.Hour).Truncate(5 * time.Minute)
	if earlyStart.UnixMilli() <= reset.UnixMilli()-week {
		test.Fatal("test fixture requires earlyStart > reset - week")
	}

	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "resp-pre-early", "resp-post-neon", "resp-post-helium")
	// Pre-early-reset call: MUST be excluded even though it is within reset - week.
	writeStep(test, cli, "conv-pre", "resp-pre-early", "gemini-4-neon-d", earlyStart.Add(-30*time.Minute), tokens{Input: 999999, Output: 88888, Read: 777777})
	// Post-early-reset calls: MUST be included.
	writeStep(test, cli, "conv-post", "resp-post-neon", "gemini-4-neon-d", earlyStart.Add(15*time.Minute), tokens{Input: 1000, Output: 200, Read: 5000})
	writeStep(test, cli, "conv-post", "resp-post-helium", "gemini-4-helium", earlyStart.Add(30*time.Minute), tokens{Input: 400, Output: 50, Read: 1000})

	// Seed a stale personal-view.dat from the pre-reset window (Start = reset - week)
	// to verify early-reset invalidates old cache immediately.
	staleCache := personalCache{
		Binding: member.localBinding(account),
		At:      now.Add(-30 * time.Second).UnixMilli(),
		Samples: []personalSample{{
			personalWindow: personalWindow{
				Pool:  "Gemini",
				Start: reset.UnixMilli() - week,
				Reset: reset.UnixMilli(),
				Buckets: []personalBucket{{
					At: earlyStart.Add(-30 * time.Minute).UnixMilli(), Model: "gemini-4-neon",
					Input: 999999, Output: 88888, Cache: 777777, Requests: 1, USD: 99.9,
				}},
			},
		}},
	}
	if err := dirs.save(personalViewFile, staleCache); err != nil {
		test.Fatal(err)
	}

	used := 4.92
	report := &familyReport{
		Group:         "Ultra-EarlyReset",
		Now:           now.UnixMilli(),
		UploadAllowed: true,
		Pools: []memberPool{{
			Name:  "Gemini",
			Start: earlyStart.UnixMilli(),
			Reset: reset.UnixMilli(),
			Read:  now.Add(-time.Minute).UnixMilli(),
			Used:  &used,
		}},
		Members: []memberRow{{Name: "Owner", You: true}},
	}
	localPools := []localQuotaReading{{
		Pool:   "Gemini",
		Read:   now.UnixMilli(),
		Reset:  reset.UnixMilli(),
		Used:   used,
		Models: []string{"gemini-4-neon", "gemini-4-helium"},
	}}

	// Verify overlayLocalQuota preserves server early-reset pool.Start.
	overlayLocalQuota(report, localPools, member, now.UnixMilli(), now.UnixMilli())
	if report.Pools[0].Start != earlyStart.UnixMilli() {
		test.Fatalf("overlayLocalQuota clobbered early-reset Start: got %d want %d", report.Pools[0].Start, earlyStart.UnixMilli())
	}

	got := dirs.scanPersonalReadOnly(test.Context(), member, account, report, localPools, now.UnixMilli())
	if len(got) != 1 {
		test.Fatalf("expected 1 personal window for early-reset Gemini pool, got %+v", got)
	}
	win := got[0]
	if win.Pool != "Gemini" || win.Start != earlyStart.UnixMilli() || win.Reset != reset.UnixMilli() {
		test.Fatalf("unexpected early-reset window bounds: %+v", win)
	}
	if len(win.Buckets) != 2 {
		test.Fatalf("expected exactly 2 post-reset buckets (excluding pre-reset call), got %+v", win.Buckets)
	}
	var totalIn, totalOut, totalCache int64
	for _, b := range win.Buckets {
		if b.At < earlyStart.UnixMilli() {
			test.Fatalf("pre-reset bucket leaked into early-reset scan: %+v", b)
		}
		totalIn += b.Input
		totalOut += b.Output
		totalCache += b.Cache
	}
	if totalIn != 1400 || totalOut != 250 || totalCache != 6000 {
		test.Fatalf("unexpected post-reset token totals: in=%d out=%d cache=%d", totalIn, totalOut, totalCache)
	}

	// Invalid Start bounds MUST be rejected cleanly.
	for name, badStart := range map[string]int64{
		"before_week": reset.UnixMilli() - week - 1,
		"future_now":  now.UnixMilli() + 1000,
		"at_reset":    reset.UnixMilli(),
	} {
		test.Run("invalid_"+name, func(test *testing.T) {
			badReport := *report
			badReport.Pools = []memberPool{{
				Name: "Gemini", Start: badStart, Reset: reset.UnixMilli(),
				Read: now.UnixMilli(), Used: &used,
			}}
			if res := dirs.scanPersonalReadOnly(test.Context(), member, account, &badReport, localPools, now.UnixMilli()); len(res) != 0 {
				test.Fatalf("invalid pool.Start (%s) was not rejected: %+v", name, res)
			}
		})
	}
}

func TestPersonalEarlyResetSlicesBuckets(test *testing.T) {
	now := time.Now()
	base := now.Truncate(5 * time.Minute)
	dirs := testPaths(test)
	stubIdentity(test, account)
	family := newFakeFamily(now)
	family.permit.HistoryFrom = base.Add(-6 * time.Hour).UnixMilli()
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
		test.Fatal(err)
	}
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		test.Fatal(err)
	}
	cacheQuota(test, dirs, now)

	earlyStart := base.Add(-20 * time.Minute)
	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(test, cli, account, "resp-before-slice", "resp-after-slice")
	writeStep(test, cli, "conv-slice", "resp-before-slice", "gemini-4-neon-d", earlyStart.Add(-15*time.Minute), tokens{Input: 5000, Output: 500, Read: 10000})
	writeStep(test, cli, "conv-slice", "resp-after-slice", "gemini-4-helium", earlyStart.Add(10*time.Minute), tokens{Input: 300, Output: 40, Read: 600})

	if st := dirs.syncRun(false); st.State != "sent" {
		test.Fatalf("sync failed: %+v", st)
	}

	// 1. Non-early-reset baseline (pool.Start == 0): both buckets remain visible.
	baseReport := dirs.readReport(false).Report
	baseGot := dirs.personal(member, account, baseReport, time.Now().UnixMilli(), 300)
	if len(baseGot) != 1 || len(baseGot[0].Buckets) != 2 {
		test.Fatalf("baseline personal expected 2 buckets, got %+v", baseGot)
	}

	// 2. Early-reset window (pool.Start == earlyStart): slices personal.dat to only >= earlyStart.
	earlyReport := dirs.readReport(false).Report
	earlyReport.Pools[0].Start = earlyStart.UnixMilli()
	earlyGot := dirs.personal(member, account, earlyReport, time.Now().UnixMilli(), 300)
	if len(earlyGot) != 1 {
		test.Fatalf("expected 1 sliced personal window, got %+v", earlyGot)
	}
	if earlyGot[0].Start != earlyStart.UnixMilli() || len(earlyGot[0].Buckets) != 1 {
		test.Fatalf("expected Start=%d with 1 post-reset bucket, got %+v", earlyStart.UnixMilli(), earlyGot[0])
	}
	b := earlyGot[0].Buckets[0]
	if b.At < earlyStart.UnixMilli() || b.Model != "gemini-4-helium" || b.Input != 300 || b.Output != 40 || b.Cache != 600 {
		test.Fatalf("sliced bucket mismatch: %+v", b)
	}

	// 3. Early-reset after all local buckets: returns empty post-reset bucket slice, never leaks pre-reset data.
	emptyReport := dirs.readReport(false).Report
	emptyReport.Pools[0].Start = base.UnixMilli()
	emptyGot := dirs.personal(member, account, emptyReport, time.Now().UnixMilli(), 300)
	if len(emptyGot) != 1 || emptyGot[0].Start != emptyReport.Pools[0].Start || len(emptyGot[0].Buckets) != 0 {
		test.Fatalf("expected empty post-reset bucket slice without leakage, got %+v", emptyGot)
	}
}

func TestCarbonUltraPoolMatchingPricingAndViewOnlyPersonal(test *testing.T) {
	now := time.Now().Truncate(5 * time.Minute)
	dirs := testPaths(test)
	stubIdentity(test, account)

	// 1. familyID preserves gemini-4-carbon-ultra while stripping deployment/effort suffixes.
	for in, want := range map[string]string{
		"gemini-4-carbon-ultra":      "gemini-4-carbon-ultra",
		"gemini-4-carbon-ultra-a":    "gemini-4-carbon-ultra",
		"gemini-4-carbon-ultra-high": "gemini-4-carbon-ultra",
		"gemini-4-carbon-ultra-d":    "gemini-4-carbon-ultra",
	} {
		if got := familyID(in); got != want {
			test.Fatalf("familyID(%q) = %q, want %q", in, got, want)
		}
	}

	// 2. Pricing guarantees 10/50/0.5 for gemini-4-carbon-ultra and future gemini-4-carbon-* variants
	// even if models.json has stale lower rates or omits the variant.
	staleCache := test.TempDir()
	staleModels := `{"google":{"models":{"gemini-4-carbon-ultra":{"cost":{"input":4,"output":20,"cache_read":0.2}}}}}`
	if err := os.WriteFile(filepath.Join(staleCache, "models.json"), []byte(staleModels), 0600); err != nil {
		test.Fatal(err)
	}
	prices := loadPrices(staleCache)
	for _, model := range []string{"gemini-4-carbon-ultra", "gemini-4-carbon-ultra-a", "gemini-4-carbon-future"} {
		r := prices.forCall(call{Model: model, tokens: tokens{Input: 1000, Output: 100, Read: 2000}})
		if r.Input != 10 || r.Output != 50 || r.Read != 0.5 {
			test.Fatalf("pricing for %q = %+v, want 10/50/0.5", model, r)
		}
	}

	// 3. Both readingAcceptsModel (collect.go) and poolAcceptsModel (personal.go) accept
	// gemini-4-carbon-ultra under Gemini when `agy usage` only lists "Gemini Carbon" -> "gemini-4-carbon".
	reset := now.Add(3 * 24 * time.Hour).Truncate(time.Second)
	rawUsage := []byte(`{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon, Gemini Helium, Gemini Hydrogen, Orchestrator (Neon), Orchestrator (Carbon)","buckets":[` +
		`{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.85,"reset_time":"` + reset.UTC().Format(time.RFC3339) + `"}]},` +
		`{"name":"Claude and GPT models","description":"Models within this group: Claude Opus 5.5, Claude Sonnet 5.5","buckets":[` +
		`{"id":"3p-weekly","window":"weekly","remaining_fraction":0.9,"reset_time":"` + reset.UTC().Format(time.RFC3339) + `"}]}]}}}`)
	grant := testPermit(now)
	readings := parseUsage(rawUsage, account, grant, now.UnixMilli())
	if len(readings) != 2 {
		test.Fatalf("expected 2 readings, got %+v", readings)
	}
	if !readingAcceptsModel(readings[0], readings, "gemini-4-carbon-ultra") {
		test.Fatalf("Gemini reading rejected gemini-4-carbon-ultra (models=%v)", readings[0].Models)
	}
	if readingAcceptsModel(readings[1], readings, "gemini-4-carbon-ultra") {
		test.Fatal("Claude & GPT reading accepted gemini-4-carbon-ultra")
	}

	localPools := parseLocalUsage(rawUsage, account, grant, now.UnixMilli())
	var geminiPool localQuotaReading
	for _, lp := range localPools {
		if lp.Pool == "Gemini" {
			geminiPool = lp
		}
	}
	if !poolAcceptsModel("Gemini", geminiPool.Models, localPools, "gemini-4-carbon-ultra") {
		test.Fatalf("poolAcceptsModel rejected gemini-4-carbon-ultra (models=%v)", geminiPool.Models)
	}
	if poolAcceptsModel("Claude & GPT", []string{"claude-opus-5-5", "claude-sonnet-5-5"}, localPools, "gemini-4-carbon-ultra") {
		test.Fatal("Claude & GPT poolAcceptsModel accepted gemini-4-carbon-ultra")
	}

	// Exact match must beat prefix match across distinct pools without ambiguity.
	splitPools := []localQuotaReading{
		{Pool: "GPT Base", Models: []string{"gpt-5"}},
		{Pool: "GPT Mini", Models: []string{"gpt-5-mini"}},
	}
	if !poolAcceptsModel("GPT Mini", splitPools[1].Models, splitPools, "gpt-5-mini") {
		test.Fatal("exact match failed to win over prefix match")
	}
	if poolAcceptsModel("GPT Base", splitPools[0].Models, splitPools, "gpt-5-mini") {
		test.Fatal("prefix match should yield to exact match in another pool")
	}

	// 4. Upload collect() accepts and prices gemini-4-carbon-ultra-a with zero unpriced calls.
	memberUpload := membership{redemption: redemption{Permit: grant}, Scope: scope{CLI: true, Desktop: true}}
	calls := map[string]call{
		"resp-cu-1": {
			ID:     "resp-cu-1",
			Model:  "gemini-4-carbon-ultra-a",
			At:     now.Add(-10 * time.Minute),
			tokens: tokens{Input: 100000, Output: 50000, Read: 260000}, // $1.00 + $2.50 + $0.13 = $3.63
		},
	}
	snap, personalSaved, err := dirs.collect(memberUpload, account, readings, calls, dirs.loadBook(memberUpload), now)
	if err != nil || len(snap.Windows) != 1 || snap.Windows[0].Pool != "Gemini" || snap.Windows[0].Unpriced != 0 {
		test.Fatalf("collect failed for gemini-4-carbon-ultra: err=%v snap=%+v", err, snap)
	}
	if math.Abs(snap.Windows[0].total()-3.63) > 1e-9 {
		test.Fatalf("collect USD = %.6f, want 3.63", snap.Windows[0].total())
	}
	if len(snap.Windows[0].Models) != 1 || snap.Windows[0].Models[0].Model != "gemini-4-carbon-ultra" {
		test.Fatalf("collect models mismatch: %+v", snap.Windows[0].Models)
	}
	if len(personalSaved.Samples) == 0 || len(personalSaved.Samples[0].Buckets) != 1 || personalSaved.Samples[0].Buckets[0].Model != "gemini-4-carbon-ultra" {
		test.Fatalf("personal sample missing gemini-4-carbon-ultra: %+v", personalSaved.Samples)
	}

	// 5. View-only scanPersonalReadOnly surfaces desktop gemini-4-carbon-ultra-a via desktop log ownership
	// AND bypasses pre-schema personal-view.dat from v0.4.19 immediately.
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		test.Fatal(err)
	}
	var viewMember membership
	if err := dirs.load(authorizationFile, &viewMember); err != nil {
		test.Fatal(err)
	}
	desktopRoot := filepath.Join(dirs.roaming, "Antigravity")
	desktopDir := filepath.Join(dirs.home, ".gemini", "antigravity")
	if err := os.MkdirAll(filepath.Join(desktopRoot, "logs"), 0700); err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(desktopRoot, "app_storage.json"), []byte(`{"agy.onboarding.lastLoginUsername":"`+account+`"}`), 0600); err != nil {
		test.Fatal(err)
	}
	callAt := now.Add(-15 * time.Minute)
	logLine := "ERROR: logging before google.Init: I" + callAt.Format("0102 15:04:05.000000") +
		" 1234 http_helpers.go:850] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: abc12345 ResponseID: resp-desktop-cu-0001\n"
	if err := os.WriteFile(filepath.Join(desktopRoot, "logs", "language_server.log"), []byte(logLine), 0600); err != nil {
		test.Fatal(err)
	}
	writeStep(test, desktopDir, "desk-cu", "resp-desktop-cu-0001", "gemini-4-carbon-ultra-a", callAt, tokens{Input: 100000, Output: 50000, Read: 260000})

	// Seed an old v0.4.19 personal-view.dat (Schema: 0) missing gemini-4-carbon-ultra.
	oldCache := personalCache{
		Binding: viewMember.localBinding(account),
		At:      now.Add(-10 * time.Second).UnixMilli(),
		Samples: []personalSample{{
			personalWindow: personalWindow{
				Pool:    "Gemini",
				Start:   reset.UnixMilli() - week,
				Reset:   reset.UnixMilli(),
				Buckets: []personalBucket{{At: callAt.UnixMilli(), Model: "gemini-4-neon", Input: 10, Requests: 1, USD: 0.01}},
			},
		}},
	}
	if err := dirs.save(personalViewFile, oldCache); err != nil {
		test.Fatal(err)
	}

	used := 15.0
	rep := &familyReport{
		Group:         "Ultra",
		Now:           now.UnixMilli(),
		UploadAllowed: true,
		Pools:         []memberPool{{Name: "Gemini", Start: reset.UnixMilli() - week, Reset: reset.UnixMilli(), Read: now.UnixMilli(), Used: &used}},
		Members:       []memberRow{{Name: "Owner", You: true}},
	}
	got := dirs.scanPersonalReadOnly(test.Context(), viewMember, account, rep, localPools, now.UnixMilli())
	if len(got) != 1 || len(got[0].Buckets) != 1 {
		test.Fatalf("expected 1 Gemini bucket with gemini-4-carbon-ultra, got %+v", got)
	}
	b := got[0].Buckets[0]
	if b.Model != "gemini-4-carbon-ultra" || b.Requests != 1 || math.Abs(b.USD-3.63) > 1e-9 {
		test.Fatalf("unexpected desktop carbon-ultra bucket: %+v", b)
	}
}

func TestViewOnlyHookRecordsLocalDesktopAnchorsWithoutUploading(test *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(test)
	stubIdentity(test, account)
	family := newFakeFamily(now)
	server := httptest.NewServer(family)
	test.Cleanup(server.Close)
	if _, err := dirs.join(server.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		test.Fatal(err)
	}
	desktopRoot := filepath.Join(dirs.roaming, "Antigravity")
	if err := os.MkdirAll(filepath.Join(desktopRoot, "logs"), 0700); err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(desktopRoot, "app_storage.json"), []byte(`{"agy.onboarding.lastLoginUsername":"`+account+`"}`), 0600); err != nil {
		test.Fatal(err)
	}
	logPath := filepath.Join(desktopRoot, "logs", "language_server.log")
	prefixLine := "ERROR: logging before google.Init: I" + now.Add(-2*time.Minute).Format("0102 15:04:05.000000") + " 1 server.go:1] ready\n"
	if err := os.WriteFile(logPath, []byte(prefixLine), 0600); err != nil {
		test.Fatal(err)
	}
	transcript := filepath.Join(dirs.home, ".gemini", "antigravity", "brain", "conv-hook-1", ".system_generated", "logs", "transcript.jsonl")
	prePayload, _ := json.Marshal(map[string]any{
		"conversationId":  "conv-hook-1",
		"transcriptPath":  transcript,
		"hookEventName":   "PreInvocation",
		"invocationNum":   1,
		"initialNumSteps": 0,
	})
	dirs.handleHookPayload(prePayload, now.Add(-10*time.Second))

	respLine := "ERROR: logging before google.Init: I" + now.Add(-5*time.Second).Format("0102 15:04:05.000000") +
		" 2 http_helpers.go:850] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t123 ResponseID: resp-hook-viewonly-01\n"
	if err := os.WriteFile(logPath, []byte(prefixLine+respLine), 0600); err != nil {
		test.Fatal(err)
	}
	postPayload, _ := json.Marshal(map[string]any{
		"conversationId":  "conv-hook-1",
		"transcriptPath":  transcript,
		"hookEventName":   "PostInvocation",
		"invocationNum":   1,
		"initialNumSteps": 0,
	})
	dirs.handleHookPayload(postPayload, now)

	book := dirs.loadAnchors()
	respHash := digest("resp-hook-viewonly-01")
	if book.Login != anchorBinding(account) {
		test.Fatalf("view-only hook did not bind anchors.json to login: %+v", book)
	}
	if _, ok := book.Proofs[respHash]; !ok {
		test.Fatalf("view-only hook did not record desktop proof in anchors.json: %+v", book.Proofs)
	}
	// View-only mode MUST still never upload.
	if st := dirs.syncRun(true); st.State != readOnly.Error() || len(family.uploads) != 0 {
		test.Fatalf("view-only sync uploaded unexpectedly: st=%+v uploads=%d", st, len(family.uploads))
	}

	// CLI-only scope (explicitly excluding desktop) must NOT record desktop anchors.
	dirsCLI := testPaths(test)
	if _, err := dirsCLI.join(server.URL+"#"+family.secret+family.permit.Code, scope{CLI: true}); err != nil {
		test.Fatal(err)
	}
	dirsCLI.handleHookPayload(prePayload, now.Add(-10*time.Second))
	if got := dirsCLI.loadAnchors(); len(got.Pending) != 0 || len(got.Proofs) != 0 {
		test.Fatalf("CLI-only hook unexpectedly recorded desktop anchors: %+v", got)
	}
}

func TestPersonalSlotLockedConcurrentWritesAndReadsNoLostUpdates(test *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs, memberA, _ := joinedPanel(test, now)

	const otherAccount = "bob@example.invalid"
	slotA := loginSlotKey(account)
	slotB := loginSlotKey(otherAccount)
	bindingA := memberA.localBinding(account)
	bindingB := digest("binding-bob-concurrent")

	reset := now.Add(24 * time.Hour)
	used := 12.0
	reportA := &familyReport{
		Group:         "Ultra",
		Now:           now.UnixMilli(),
		UploadAllowed: true,
		Pools:         []memberPool{{Name: "Gemini", Start: reset.UnixMilli() - week, Reset: reset.UnixMilli(), Read: now.UnixMilli(), Used: &used}},
		Members:       []memberRow{{Name: "Alice", You: true}},
	}

	const rounds = 12
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// Writer 1: mirrors syncRun holding sync.lock -> acquiring personal-view.lock via savePersonalSlotLocked.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range rounds {
			unlockSync, err := dirs.lockExclusive(context.Background(), syncLockFile, stateLockTimeout)
			if err != nil {
				errCh <- err
				return
			}
			cache := personalCache{At: now.UnixMilli() + int64(i), Binding: bindingA}
			saveErr := dirs.withHeldLock(syncLockFile).savePersonalSlotLocked(context.Background(), personalFile, slotA, cache)
			unlockSync()
			if saveErr != nil {
				errCh <- saveErr
				return
			}
		}
	}()

	// Writer 2: concurrent writer acquiring personal-view.lock directly for a distinct slot.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range rounds {
			cache := personalCache{At: now.UnixMilli() + int64(i), Binding: bindingB}
			if err := dirs.savePersonalSlotLocked(context.Background(), personalFile, slotB, cache); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Readers: concurrent personal() and scanPersonalReadOnly() calls.
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range rounds {
			_ = dirs.personal(memberA, account, reportA, now.UnixMilli(), 300)
		}
	}()
	go func() {
		defer wg.Done()
		for range rounds {
			_ = dirs.scanPersonalReadOnly(context.Background(), memberA, account, reportA, nil, now.UnixMilli())
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			test.Fatalf("concurrent personal.dat access failed: %v", err)
		}
	}

	gotA, _, errA := dirs.loadPersonalSlotSafe(context.Background(), personalFile, slotA, bindingA)
	if errA != nil || gotA.Binding != bindingA || gotA.At != now.UnixMilli()+int64(rounds-1) {
		test.Fatalf("slotA lost update: got=%+v err=%v", gotA, errA)
	}
	gotB, _, errB := dirs.loadPersonalSlotSafe(context.Background(), personalFile, slotB, bindingB)
	if errB != nil || gotB.Binding != bindingB || gotB.At != now.UnixMilli()+int64(rounds-1) {
		test.Fatalf("slotB lost update: got=%+v err=%v", gotB, errB)
	}

	// Holding personal-view.lock must cause savePersonalSlotLocked with a short context deadline
	// to skip writing without mutating personal.dat.
	unlockView, err := dirs.lockExclusive(context.Background(), personalViewLockFile, stateLockTimeout)
	if err != nil {
		test.Fatalf("lockExclusive(personal-view.lock): %v", err)
	}
	shortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	err = dirs.savePersonalSlotLocked(shortCtx, personalFile, slotA, personalCache{At: now.UnixMilli() + 9999, Binding: bindingA})
	cancel()
	unlockView()
	if err == nil {
		test.Fatal("expected savePersonalSlotLocked to fail when personal-view.lock is held")
	}
	afterTimeout, _, errAfter := dirs.loadPersonalSlotSafe(context.Background(), personalFile, slotA, bindingA)
	if errAfter != nil || afterTimeout.At != now.UnixMilli()+int64(rounds-1) {
		test.Fatalf("personal.dat was modified despite lock timeout: got=%+v err=%v", afterTimeout, errAfter)
	}
}
