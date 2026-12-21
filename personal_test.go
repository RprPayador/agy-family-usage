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
	if bucket.At != start || bucket.Requests != 1 || bucket.Input != 8 || bucket.Output != 13 || bucket.Cache != 100 ||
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
	ambiguous := pool
	ambiguous.Pool = "Claude & GPT"
	if _, saved, err := dirs.collect(member, account, []reading{pool, ambiguous}, calls, dirs.loadBook(member), now); err != noEvidence ||
		len(saved.Samples[0].Buckets)+len(saved.Samples[1].Buckets) != 0 {
		test.Fatal("ambiguous model attributed to a pool")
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
