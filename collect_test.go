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
