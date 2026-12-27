package main

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractPoolModelsAllBundledPrices(t *testing.T) {
	prices := baseBundledPrices()
	if len(prices) == 0 {
		t.Fatal("baseBundledPrices() returned empty catalog")
	}

	keys := make([]string, 0, len(prices))
	for id := range prices {
		keys = append(keys, id)
	}
	slices.Sort(keys)

	for _, id := range keys {
		want := []string{familyID(id)}
		got := extractPoolModels(id, "")
		if !slices.Equal(got, want) {
			t.Errorf("extractPoolModels(%q, \"\") = %v, want %v", id, got, want)
		}
	}
}

func TestExtractPoolModelsDisplayNamesAndAliases(t *testing.T) {
	cases := []struct {
		name        string
		description string
		fallback    string
		want        []string
	}{
		{
			name:        "GPT-4o and GPT-4o Mini",
			description: "GPT-4o, GPT-4o Mini",
			want:        []string{"gpt-4o", "gpt-4o-mini"},
		},
		{
			name:        "GPT Daybreak Blue and Red Latest",
			description: "GPT-Daybreak-Blue-Latest, GPT-Daybreak-Red-Latest",
			want:        []string{"gpt-daybreak-blue-latest", "gpt-daybreak-red-latest"},
		},
		{
			name:        "Gemini Latest family",
			description: "Gemini Pro Latest, Gemini Flash Latest, Gemini Flash Lite Latest",
			want:        []string{"gemini-pro-latest", "gemini-flash-latest", "gemini-flash-lite-latest"},
		},
		{
			name:        "GPT-6 family display names",
			description: "GPT-6.3 Astra, GPT-6.2 Sol, GPT-6.1 Terra, GPT-6 Luna",
			want:        []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"},
		},
		{
			name:        "GPT-5.3 Codex and GPT-5.4 Mini/Nano",
			description: "GPT-5.3 Codex, GPT-5.4 Mini, GPT-5.4 Nano",
			want:        []string{"gpt-5.3-codex", "gpt-5.4-mini", "gpt-5.4-nano"},
		},
		{
			name:        "Claude hyphen and dot minor versions",
			description: "Claude Opus 5-5, Claude Opus 5.6, Claude Fable 5-2, Claude Fable 5.1",
			want:        []string{"claude-opus-5-5", "claude-opus-5-6", "claude-fable-5-2", "claude-fable-5-1"},
		},
		{
			name:        "Claude Mythos alias normalizes to Fable",
			description: "Claude Mythos 5-1, Claude Mythos 5.2",
			want:        []string{"claude-fable-5-1", "claude-fable-5-2"},
		},
		{
			name:        "Long Gemini variants do not truncate to shorter alias",
			description: "gemini-3-pro-image, gemini-3.1-pro-preview-customtools, gemini-3-flash-agent",
			want:        []string{"gemini-3-pro-image", "gemini-3.1-pro-preview-customtools", "gemini-3.5-flash"},
		},
		{
			name:        "Prose words and parenthetical effort tags are not swallowed",
			description: "Includes GPT-5.4 models and GPT-5.4 Mini (High) plus Claude Opus 5-5 (Thinking)",
			want:        []string{"gpt-5.4", "gpt-5.4-mini", "claude-opus-5-5"},
		},
		{
			name:        "Unlisted snapshot and future minor version are not truncated by catalog prefix",
			description: "GPT-5.4-20260501, Claude Opus 5-7, GPT-5.4 Codex",
			want:        []string{"gpt-5.4-20260501", "claude-opus-5-7", "gpt-5.4-codex"},
		},
		{
			name:        "Fallback pool name used when description has no models",
			description: "Shared weekly quota pool",
			fallback:    "GPT-5.4 Mini",
			want:        []string{"gpt-5.4-mini"},
		},
		{
			name:        "Orchestrator role mapping preserved",
			description: "Orchestrator (Carbon)",
			fallback:    "Gemini",
			want:        []string{"gemini-4-carbon", "gemini-4-hydrogen"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractPoolModels(tc.description, tc.fallback)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("extractPoolModels(%q, %q) = %v, want %v", tc.description, tc.fallback, got, tc.want)
			}
		})
	}
}

func TestExtractPoolModelsMultiPoolAttributionEndToEnd(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	reset := now.Add(5 * 24 * time.Hour).Format(time.RFC3339)
	account := "tester@example.com"
	grant := testPermit(now)

	rawUsage := []byte(fmt.Sprintf(`{
		"status": "SUCCESS",
		"email": %q,
		"command": {
			"name": "usage",
			"data": {
				"email": %q,
				"groups": [
					{
						"displayName": "GPT-6 Astra",
						"description": "GPT-6 Astra, GPT-6.3 Astra",
						"buckets": [{"bucket_id": "gpt6_astra_weekly", "window": "weekly", "remainingFraction": 0.8, "resetTime": %q}]
					},
					{
						"displayName": "GPT-6 Luna",
						"description": "GPT-6 Luna",
						"buckets": [{"bucket_id": "gpt6_luna_weekly", "window": "weekly", "remainingFraction": 0.9, "resetTime": %q}]
					},
					{
						"displayName": "Claude Opus 5",
						"description": "Claude Opus 5",
						"buckets": [{"bucket_id": "claude_opus5_weekly", "window": "weekly", "remainingFraction": 0.7, "resetTime": %q}]
					},
					{
						"displayName": "Claude Opus 5-5",
						"description": "Claude Opus 5-5, Claude Fable 5-2, Claude Mythos 5-1",
						"buckets": [{"bucket_id": "claude_opus55_weekly", "window": "weekly", "remainingFraction": 0.6, "resetTime": %q}]
					},
					{
						"displayName": "GPT-5.4",
						"description": "GPT-5.4 models",
						"buckets": [{"bucket_id": "gpt54_weekly", "window": "weekly", "remainingFraction": 0.5, "resetTime": %q}]
					},
					{
						"displayName": "GPT-5.4 Mini",
						"description": "GPT-5.4 Mini, GPT-5.4 Nano",
						"buckets": [{"bucket_id": "gpt54_mini_weekly", "window": "weekly", "remainingFraction": 0.4, "resetTime": %q}]
					},
					{
						"displayName": "Latest & 4o",
						"description": "Gemini Pro Latest, Gemini Flash Latest, Gemini Flash Lite Latest, GPT-4o, GPT-4o Mini, GPT-Daybreak-Blue-Latest, GPT-Daybreak-Red-Latest",
						"buckets": [{"bucket_id": "latest_4o_weekly", "window": "weekly", "remainingFraction": 0.3, "resetTime": %q}]
					}
				]
			}
		}
	}`, account, account, reset, reset, reset, reset, reset, reset, reset))

	readings := parseUsage(rawUsage, account, grant, now.UnixMilli())
	if len(readings) != 7 {
		t.Fatalf("parseUsage returned %d readings, want 7: %+v", len(readings), readings)
	}
	localPools := parseLocalUsage(rawUsage, account, grant, now.UnixMilli())
	if len(localPools) != 7 {
		t.Fatalf("parseLocalUsage returned %d pools, want 7: %+v", len(localPools), localPools)
	}

	readingByPool := map[string]reading{}
	for _, r := range readings {
		readingByPool[r.Pool] = r
	}
	localByPoolID := map[string]localQuotaReading{}
	for _, lp := range localPools {
		localByPoolID[lp.Pool] = lp
	}

	assertions := []struct {
		model    string
		wantPool string
	}{
		{model: "gpt-6-astra", wantPool: "GPT-6 Astra"},
		{model: "gpt-6.3-astra", wantPool: "GPT-6 Astra"},
		{model: "gpt-6-luna", wantPool: "GPT-6 Luna"},
		{model: "claude-opus-5", wantPool: "Claude Opus 5"},
		{model: "claude-opus-5-5", wantPool: "Claude Opus 5-5"},
		{model: "claude-fable-5-2", wantPool: "Claude Opus 5-5"},
		{model: "claude-mythos-5-1", wantPool: "Claude Opus 5-5"},
		{model: "gpt-5.4", wantPool: "GPT-5.4"},
		{model: "gpt-5.4-mini", wantPool: "GPT-5.4 Mini"},
		{model: "gpt-5.4-nano", wantPool: "GPT-5.4 Mini"},
		{model: "gemini-pro-latest", wantPool: "Latest & 4o"},
		{model: "gemini-flash-latest", wantPool: "Latest & 4o"},
		{model: "gemini-flash-lite-latest", wantPool: "Latest & 4o"},
		{model: "gpt-4o", wantPool: "Latest & 4o"},
		{model: "gpt-4o-mini", wantPool: "Latest & 4o"},
		{model: "gpt-daybreak-blue-latest", wantPool: "Latest & 4o"},
		{model: "gpt-daybreak-red-latest", wantPool: "Latest & 4o"},
	}

	for _, tc := range assertions {
		wantReading, ok := readingByPool[tc.wantPool]
		if !ok {
			t.Fatalf("missing reading for pool %q", tc.wantPool)
		}
		if !readingAcceptsModel(wantReading, readings, tc.model) {
			t.Errorf("readingAcceptsModel rejected model %q for pool %q (models=%v)", tc.model, tc.wantPool, wantReading.Models)
		}
		for _, other := range readings {
			if other.Pool == tc.wantPool {
				continue
			}
			if readingAcceptsModel(other, readings, tc.model) {
				t.Errorf("readingAcceptsModel unexpectedly accepted model %q in pool %q (models=%v)", tc.model, other.Pool, other.Models)
			}
		}

		wantLocalID := poolID(tc.wantPool)
		wantLocal, ok := localByPoolID[wantLocalID]
		if !ok {
			t.Fatalf("missing local pool for %q (id=%q)", tc.wantPool, wantLocalID)
		}
		if !poolAcceptsModel(wantLocal.Pool, wantLocal.Models, localPools, tc.model) {
			t.Errorf("poolAcceptsModel rejected model %q for pool %q (models=%v)", tc.model, tc.wantPool, wantLocal.Models)
		}
		for _, other := range localPools {
			if other.Pool == wantLocal.Pool {
				continue
			}
			if poolAcceptsModel(other.Pool, other.Models, localPools, tc.model) {
				t.Errorf("poolAcceptsModel unexpectedly accepted model %q in pool %q (models=%v)", tc.model, other.Pool, other.Models)
			}
		}
	}
}

func TestCollectMarksOverlapForUnlistedAndEmptyModelInCurrentWindow(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dirs := testPaths(t)
	grant := testPermit(now)
	grant.From = now.Add(-14 * 24 * time.Hour).UnixMilli()
	member := membership{redemption: redemption{Permit: grant, Upload: "upload-token"}}
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	pools := []reading{
		{Pool: "Gemini", Read: now.UnixMilli(), Reset: reset, Used: 12, Models: []string{"gemini-4-carbon"}},
		{Pool: "Claude", Read: now.UnixMilli(), Reset: reset, Used: 8, Models: []string{"claude-opus-4-8"}},
	}

	for _, model := range []string{"mystery-new-model-9", ""} {
		name := model
		if name == "" {
			name = "empty-model"
		}
		t.Run(name, func(t *testing.T) {
			calls := map[string]call{
				"unlisted": {
					ID:     "unlisted",
					Model:  model,
					At:     now.Add(-time.Hour),
					tokens: tokens{Input: 1000, Output: 500},
				},
			}
			book := &bookFile{Binding: digest(member.Upload), Pools: map[string][]bookWindow{}}
			report, _, err := dirs.collect(member, account, pools, calls, book, now)
			if err != nil {
				t.Fatalf("collect failed: %v", err)
			}
			if len(report.Windows) != 2 {
				t.Fatalf("expected 2 windows, got %+v", report.Windows)
			}
			for _, w := range report.Windows {
				if !w.Overlap || !w.Incomplete {
					t.Fatalf("expected Overlap and Incomplete on pool %q, got %+v", w.Pool, w)
				}
				if w.Last != 0 || w.total() != 0 || w.totalTokens() != 0 || w.Unpriced != 0 || len(w.Buckets) != 0 || len(w.Models) != 0 {
					t.Fatalf("unattributed call should not add usage to pool %q: %+v", w.Pool, w)
				}
			}
			sanitized, ok := sanitizeSnapshotForUpload(report)
			if !ok || !snapshotValid(sanitized) {
				t.Fatalf("overlap-only snapshot failed upload validation: ok=%v snap=%+v", ok, report)
			}

			// book.update must retain overlap-only windows even when Last == 0,
			// so a subsequent cycle carries Overlap & Incomplete into line.Previous.
			book.update(report)
			nextNow := time.UnixMilli(reset).Add(2 * time.Hour)
			nextReset := nextNow.Add(7*24*time.Hour - 2*time.Hour).UnixMilli()
			nextGrant := testPermit(nextNow)
			nextGrant.From = grant.From
			nextMember := membership{redemption: redemption{Permit: nextGrant, Upload: member.Upload}}
			nextPools := []reading{
				{Pool: "Gemini", Read: nextNow.UnixMilli(), Reset: nextReset, Used: 0, Models: []string{"gemini-4-carbon"}},
				{Pool: "Claude", Read: nextNow.UnixMilli(), Reset: nextReset, Used: 0, Models: []string{"claude-opus-4-8"}},
			}
			nextReport, _, err := dirs.collect(nextMember, account, nextPools, map[string]call{}, book, nextNow)
			if err != nil {
				t.Fatalf("next-cycle collect failed: %v", err)
			}
			if len(nextReport.Windows) != 2 {
				t.Fatalf("expected 2 windows carrying previous overlap, got %+v", nextReport.Windows)
			}
			for _, w := range nextReport.Windows {
				if w.Overlap || len(w.Previous) != 1 || !w.Previous[0].Overlap || !w.Previous[0].Incomplete {
					t.Fatalf("expected carried previous overlap for pool %q, got %+v", w.Pool, w)
				}
			}
			if sanitizedNext, ok := sanitizeSnapshotForUpload(nextReport); !ok || !snapshotValid(sanitizedNext) {
				t.Fatalf("next-cycle carried overlap snapshot failed validation: ok=%v snap=%+v", ok, nextReport)
			}
		})
	}
}

func TestCollectMarksOverlapOnMultiPoolTie(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dirs := testPaths(t)
	grant := testPermit(now)
	grant.From = now.Add(-14 * 24 * time.Hour).UnixMilli()
	member := membership{redemption: redemption{Permit: grant, Upload: "upload-token"}}
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	pools := []reading{
		{Pool: "Claude", Read: now.UnixMilli(), Reset: reset, Used: 20, Models: []string{"claude-opus-4-8"}},
		{Pool: "Claude & GPT", Read: now.UnixMilli(), Reset: reset, Used: 15, Models: []string{"claude-opus-4-8", "gpt-5.4"}},
		{Pool: "Gemini", Read: now.UnixMilli(), Reset: reset, Used: 10, Models: []string{"gemini-4-carbon"}},
	}
	calls := map[string]call{
		"tied": {
			ID:     "tied",
			Model:  "claude-opus-4-8",
			At:     now.Add(-2 * time.Hour),
			tokens: tokens{Input: 100000, Output: 50000},
		},
		"gemini": {
			ID:     "gemini",
			Model:  "gemini-4-carbon",
			At:     now.Add(-time.Hour),
			tokens: tokens{Input: 100000, Output: 50000},
		},
	}

	report, _, err := dirs.collect(member, account, pools, calls, &bookFile{Pools: map[string][]bookWindow{}}, now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(report.Windows) != 3 {
		t.Fatalf("expected 3 windows, got %+v", report.Windows)
	}
	byPool := map[string]window{}
	for _, w := range report.Windows {
		byPool[w.Pool] = w
	}
	for _, name := range []string{"Claude", "Claude & GPT"} {
		w := byPool[name]
		if !w.Overlap || !w.Incomplete || w.Last != 0 || w.total() != 0 || w.Unpriced != 0 {
			t.Fatalf("tied pool %q should only record Overlap/Incomplete: %+v", name, w)
		}
	}
	// Third pool uniquely accepts gemini-4-carbon and also gets Overlap conservatively
	// because the tied call cannot be attributed to any pool.
	gemini := byPool["Gemini"]
	if !gemini.Overlap || !gemini.Incomplete {
		t.Fatalf("expected conservative Overlap/Incomplete on Gemini during tie, got %+v", gemini)
	}
	if gemini.Last != calls["gemini"].At.UnixMilli() || gemini.total() <= 0 || gemini.Unpriced != 0 {
		t.Fatalf("expected Gemini attributed usage preserved alongside Overlap, got %+v", gemini)
	}
	if sanitized, ok := sanitizeSnapshotForUpload(report); !ok || !snapshotValid(sanitized) {
		t.Fatalf("tie snapshot failed upload validation: ok=%v snap=%+v", ok, report)
	}
}

func TestCollectMarksOverlapInPreviousWindowAndPreservesAcrossCacheMerge(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dirs := testPaths(t)
	grant := testPermit(now)
	grant.From = now.Add(-21 * 24 * time.Hour).UnixMilli()
	member := membership{redemption: redemption{Permit: grant, Upload: "upload-token"}}
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	start := reset - week
	priorStart := start - week
	priorEnd := start

	pools := []reading{
		{Pool: "Gemini", Read: now.UnixMilli(), Reset: reset, Used: 10, Models: []string{"gemini-4-carbon"}},
	}
	book := &bookFile{
		Binding: digest(member.Upload),
		Pools: map[string][]bookWindow{
			"Gemini": {{
				Start: priorStart,
				End:   priorEnd,
				amount: amount{
					Input:        25.0,
					Output:       15.0,
					InputTokens:  500000,
					OutputTokens: 250000,
				},
			}},
		},
	}
	calls := map[string]call{
		"prior-unattributed": {
			ID:     "prior-unattributed",
			Model:  "brand-new-unlisted-model",
			At:     time.UnixMilli(priorStart + 3600*1000),
			tokens: tokens{Input: 10000, Output: 5000},
		},
	}

	report, _, err := dirs.collect(member, account, pools, calls, book, now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(report.Windows) != 1 {
		t.Fatalf("expected 1 window, got %+v", report.Windows)
	}
	w := report.Windows[0]
	if w.Overlap || w.Incomplete || w.Last != 0 {
		t.Fatalf("current window should remain clean when unattributed call is in previous window: %+v", w)
	}
	if len(w.Previous) != 1 {
		t.Fatalf("expected 1 previous window, got %+v", w.Previous)
	}
	prior := w.Previous[0]
	if !prior.Overlap || !prior.Incomplete {
		t.Fatalf("expected previous window to retain Overlap & Incomplete over higher cached amount: %+v", prior)
	}
	if prior.total() != 40.0 || prior.Unpriced != 0 {
		t.Fatalf("expected higher cached amount preserved, got %+v", prior)
	}
	if sanitized, ok := sanitizeSnapshotForUpload(report); !ok || !snapshotValid(sanitized) {
		t.Fatalf("previous-window overlap snapshot failed validation: ok=%v snap=%+v", ok, report)
	}

	// Verify book.update and observedAmount preserve Overlap in both merge directions.
	book.update(report)
	if got := book.Pools["Gemini"]; len(got) != 1 || !got[0].Overlap || !got[0].Incomplete || got[0].total() != 40.0 {
		t.Fatalf("book.update lost Overlap when merging higher cached amount: %+v", got)
	}
	mergedFromSaved := observedAmount(amount{Input: 50}, amount{Input: 10, Overlap: true})
	if !mergedFromSaved.Overlap || !mergedFromSaved.Incomplete || mergedFromSaved.total() != 50 {
		t.Fatalf("observedAmount lost saved Overlap when current had higher total: %+v", mergedFromSaved)
	}
	mergedFromCurrent := observedAmount(amount{Input: 10, Overlap: true}, amount{Input: 50})
	if !mergedFromCurrent.Overlap || !mergedFromCurrent.Incomplete || mergedFromCurrent.total() != 50 {
		t.Fatalf("observedAmount lost current Overlap when saved had higher total: %+v", mergedFromCurrent)
	}
}

func TestCollectIgnoresOutOfRangeUnattributedCallsAndOtherPoolCalls(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dirs := testPaths(t)
	grant := testPermit(now)
	grant.From = now.Add(-14 * 24 * time.Hour).UnixMilli()
	member := membership{redemption: redemption{Permit: grant, Upload: "upload-token"}}
	reset := now.Add(3 * 24 * time.Hour).UnixMilli()
	pools := []reading{
		{Pool: "Gemini", Read: now.UnixMilli(), Reset: reset, Used: 10, Models: []string{"gemini-4-carbon"}},
		{Pool: "Claude", Read: now.UnixMilli(), Reset: reset, Used: 5, Models: []string{"claude-opus-4-8"}},
	}

	// Out-of-range unattributed calls alone should yield noEvidence and never mark Overlap.
	outOfRange := map[string]call{
		"before-permit": {ID: "before-permit", Model: "unlisted-model", At: time.UnixMilli(grant.usageFrom() - 1), tokens: tokens{Input: 100}},
		"after-now":     {ID: "after-now", Model: "unlisted-model", At: now.Add(time.Second), tokens: tokens{Input: 100}},
		"at-reset":      {ID: "at-reset", Model: "unlisted-model", At: time.UnixMilli(reset), tokens: tokens{Input: 100}},
	}
	if _, _, err := dirs.collect(member, account, pools, outOfRange, &bookFile{Pools: map[string][]bookWindow{}}, now); err != noEvidence {
		t.Fatalf("expected noEvidence for out-of-range unattributed calls, got %v", err)
	}

	// A call uniquely accepted by Gemini alongside out-of-range unattributed calls
	// must NOT taint Gemini or emit an overlap window for Claude.
	calls := map[string]call{
		"before-permit": outOfRange["before-permit"],
		"after-now":     outOfRange["after-now"],
		"at-reset":      outOfRange["at-reset"],
		"gemini-ok": {
			ID:     "gemini-ok",
			Model:  "gemini-4-carbon",
			At:     now.Add(-time.Hour),
			tokens: tokens{Input: 100000, Output: 50000},
		},
	}
	report, _, err := dirs.collect(member, account, pools, calls, &bookFile{Pools: map[string][]bookWindow{}}, now)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(report.Windows) != 1 || report.Windows[0].Pool != "Gemini" {
		t.Fatalf("expected only Gemini window, got %+v", report.Windows)
	}
	if report.Windows[0].Overlap || report.Windows[0].Incomplete {
		t.Fatalf("Gemini window should not be marked Overlap/Incomplete: %+v", report.Windows[0])
	}
	if sanitized, ok := sanitizeSnapshotForUpload(report); !ok || !snapshotValid(sanitized) {
		t.Fatalf("clean cross-pool snapshot failed validation: ok=%v snap=%+v", ok, report)
	}
}

func TestUsageEmailMatches(t *testing.T) {
	cases := []struct {
		name   string
		login  string
		emails []string
		want   bool
	}{
		{name: "empty_login_with_email", login: "", emails: []string{"user@example.com"}, want: false},
		{name: "empty_login_empty_candidates", login: "", emails: []string{"", ""}, want: false},
		{name: "whitespace_login", login: "  \t ", emails: []string{"user@example.com"}, want: false},
		{name: "no_candidates", login: "user@example.com", emails: nil, want: true},
		{name: "single_empty_candidate", login: "user@example.com", emails: []string{""}, want: true},
		{name: "all_empty_candidates_real_agy_output", login: "user@example.com", emails: []string{"", ""}, want: true},
		{name: "all_whitespace_candidates", login: "user@example.com", emails: []string{"   ", "\t\n "}, want: true},
		{name: "single_match", login: "user@example.com", emails: []string{"user@example.com"}, want: true},
		{name: "first_matches_second_empty", login: "user@example.com", emails: []string{"user@example.com", ""}, want: true},
		{name: "first_empty_second_matches", login: "user@example.com", emails: []string{"", "user@example.com"}, want: true},
		{name: "first_whitespace_second_matches", login: "user@example.com", emails: []string{"  \t", " USER@EXAMPLE.COM "}, want: true},
		{name: "both_match_case_and_whitespace", login: " User@Example.com ", emails: []string{"USER@example.com", "\tuser@example.com\n"}, want: true},
		{name: "single_mismatch", login: "user@example.com", emails: []string{"other@example.com"}, want: false},
		{name: "first_matches_second_mismatches", login: "user@example.com", emails: []string{"user@example.com", "other@example.com"}, want: false},
		{name: "first_mismatches_second_matches", login: "user@example.com", emails: []string{"other@example.com", "user@example.com"}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := usageEmailMatches(tc.login, tc.emails...); got != tc.want {
				t.Fatalf("usageEmailMatches(%q, %q) = %v, want %v", tc.login, tc.emails, got, tc.want)
			}
		})
	}
}

func TestQuotaFetchEnforcesLoginConsistencyBeforeAndAfterUsage(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-quota-login-guard")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	var activeLogin atomic.Value
	activeLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return activeLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
		t.Fatal(err)
	}
	store, _, err := dirs.loadMemberships()
	if err != nil {
		t.Fatal(err)
	}
	_, slotA, ok := store.slotForLogin(acctA)
	if !ok {
		t.Fatalf("missing membership slot for %s", acctA)
	}
	memberA := slotA.Member

	var fetchCalls atomic.Int32
	prevUsageErr := usageSourceErr
	t.Cleanup(func() { usageSourceErr = prevUsageErr })

	// 1. Pre-fetch drift: keyring login already switched to acctB before quota fetch.
	// Must fail closed with identityMissing without invoking `agy usage`.
	activeLogin.Store(acctB)
	usageSourceErr = func(context.Context, paths) ([]byte, error) {
		fetchCalls.Add(1)
		return quotaDocument(now), nil
	}
	if got, err := dirs.quotaWithTimeoutErr(t.Context(), memberA, acctA, 2*time.Second); !errors.Is(err, identityMissing) || got.Raw != "" {
		t.Fatalf("pre-fetch login drift = (%+v, %v), want (empty, identityMissing)", got, err)
	}
	if calls := fetchCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 CLI calls on pre-fetch login drift, got %d", calls)
	}

	// 2. Mid-fetch switch: login starts as acctA, switches to acctB while `agy usage`
	// runs and returns real email-less JSON. Must reject and not cache into acctA's slot.
	activeLogin.Store(acctA)
	usageSourceErr = func(context.Context, paths) ([]byte, error) {
		fetchCalls.Add(1)
		activeLogin.Store(acctB)
		return quotaDocument(now), nil
	}
	if got, err := dirs.quotaWithTimeoutErr(t.Context(), memberA, acctA, 2*time.Second); !errors.Is(err, identityMissing) || got.Raw != "" {
		t.Fatalf("mid-fetch login switch = (%+v, %v), want (empty, identityMissing)", got, err)
	}
	if calls := fetchCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 CLI call on mid-fetch switch, got %d", calls)
	}
	if _, ok := dirs.readCachedQuota(memberA, acctA, quotaCacheTTL); ok {
		t.Fatal("mid-fetch login switch polluted acctA quota cache")
	}

	// 3. Consistent login with real email-less `agy usage` output: must succeed and parse.
	activeLogin.Store(acctA)
	usageSourceErr = func(context.Context, paths) ([]byte, error) {
		fetchCalls.Add(1)
		return quotaDocument(now), nil
	}
	got, err := dirs.quotaWithTimeoutErr(t.Context(), memberA, acctA, 2*time.Second)
	if err != nil || got.Raw == "" {
		t.Fatalf("consistent login email-less quota = (%+v, %v), want non-empty quota and nil err", got, err)
	}
	readings, parseErr := parseUsageWithReason([]byte(got.Raw), acctA, memberA.Permit, got.At)
	if parseErr != nil || len(readings) == 0 {
		t.Fatalf("parseUsageWithReason on real email-less output = (%+v, %v), want readings and nil err", readings, parseErr)
	}
	if local := parseLocalUsage([]byte(got.Raw), acctA, memberA.Permit, got.At); len(local) == 0 {
		t.Fatal("parseLocalUsage on real email-less output returned empty pools")
	}
}
