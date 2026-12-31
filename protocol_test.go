package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAmountAddModelCompactsDeterministicallyTo128(t *testing.T) {
	var bill amount
	var wantInput, wantOutput, wantCache float64
	var wantInTok, wantOutTok, wantCacheTok int64
	var wantUnpriced int

	// Add 160 distinct models with increasing cost so the highest-value models
	// arrive last and must still be preserved in the top 127.
	for i := 1; i <= 160; i++ {
		name := fmt.Sprintf("gemini-model-%03d", i)
		part := amount{
			Input:        float64(i) * 0.1,
			Output:       float64(i) * 0.2,
			Cache:        0.05,
			InputTokens:  int64(i) * 100,
			OutputTokens: int64(i) * 50,
			CacheTokens:  10,
		}
		if i%20 == 0 {
			part.Unpriced = 1
			part.Overlap = true
			part.Incomplete = true
		}
		bill.Input += part.Input
		bill.Output += part.Output
		bill.Cache += part.Cache
		bill.InputTokens += part.InputTokens
		bill.OutputTokens += part.OutputTokens
		bill.CacheTokens += part.CacheTokens
		bill.Unpriced += part.Unpriced
		bill.addModel(name, part)

		wantInput += part.Input
		wantOutput += part.Output
		wantCache += part.Cache
		wantInTok += part.InputTokens
		wantOutTok += part.OutputTokens
		wantCacheTok += part.CacheTokens
		wantUnpriced += part.Unpriced
	}

	if len(bill.Models) != maxBillModels {
		t.Fatalf("len(bill.Models) = %d, want %d", len(bill.Models), maxBillModels)
	}
	if !bill.validForUpload() {
		t.Fatalf("compacted bill failed validForUpload()")
	}

	// Verify exact reconciliation of USD, tokens, unpriced, and top-127 retention.
	var sumInput, sumOutput, sumCache float64
	var sumInTok, sumOutTok, sumCacheTok int64
	var sumUnpriced int
	seen := map[string]bool{}
	otherCount := 0
	for _, entry := range bill.Models {
		if seen[entry.Model] {
			t.Fatalf("duplicate model entry %q", entry.Model)
		}
		seen[entry.Model] = true
		if entry.Model == otherModelName {
			otherCount++
		}
		sumInput += entry.Input
		sumOutput += entry.Output
		sumCache += entry.Cache
		sumInTok += entry.InputTokens
		sumOutTok += entry.OutputTokens
		sumCacheTok += entry.CacheTokens
		sumUnpriced += entry.Unpriced
	}
	if otherCount != 1 {
		t.Fatalf("expected exactly 1 %q bucket, got %d", otherModelName, otherCount)
	}
	// Top 127 models are 34..160; models 1..33 must be folded into "other".
	for i := 34; i <= 160; i++ {
		if !seen[fmt.Sprintf("gemini-model-%03d", i)] {
			t.Fatalf("expected top model gemini-model-%03d to be retained", i)
		}
	}
	for i := 1; i <= 33; i++ {
		if seen[fmt.Sprintf("gemini-model-%03d", i)] {
			t.Fatalf("expected low-spend model gemini-model-%03d to be folded into other", i)
		}
	}
	if math.Abs(sumInput-wantInput) > 1e-6 || math.Abs(sumOutput-wantOutput) > 1e-6 || math.Abs(sumCache-wantCache) > 1e-6 {
		t.Fatalf("USD mismatch after compaction: got (%.6f,%.6f,%.6f) want (%.6f,%.6f,%.6f)",
			sumInput, sumOutput, sumCache, wantInput, wantOutput, wantCache)
	}
	if sumInTok != wantInTok || sumOutTok != wantOutTok || sumCacheTok != wantCacheTok || sumUnpriced != wantUnpriced {
		t.Fatalf("token/unpriced mismatch after compaction: got (%d,%d,%d,%d) want (%d,%d,%d,%d)",
			sumInTok, sumOutTok, sumCacheTok, sumUnpriced, wantInTok, wantOutTok, wantCacheTok, wantUnpriced)
	}
}

func TestAmountAddModelPreexistingOtherNoDuplicate(t *testing.T) {
	var bill amount
	bill.addModel(otherModelName, amount{Input: 5, InputTokens: 500})
	for i := 1; i <= 140; i++ {
		bill.addModel(fmt.Sprintf("claude-m-%03d", i), amount{Input: float64(i), InputTokens: int64(i) * 10})
	}
	if len(bill.Models) != maxBillModels {
		t.Fatalf("len(bill.Models) = %d, want %d", len(bill.Models), maxBillModels)
	}
	otherCount := 0
	for _, m := range bill.Models {
		if m.Model == otherModelName {
			otherCount++
		}
	}
	if otherCount != 1 {
		t.Fatalf("expected single %q entry, got %d", otherModelName, otherCount)
	}
	if !bill.validForUpload() {
		t.Fatalf("bill with preexisting other failed validForUpload()")
	}
}

func TestRequestPreUploadValidationAndHTTP400Classification(t *testing.T) {
	var hits atomic.Int64
	var status atomic.Int32
	status.Store(http.StatusBadRequest)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()

	member := membership{
		Server: server.URL,
		redemption: redemption{
			Upload: strings.Repeat("a", 64),
		},
	}
	now := time.Now().UnixMilli()

	invalidSnapshots := map[string]*snapshot{
		"nan_input": {
			Basis:   basis,
			At:      now,
			Windows: []window{{Pool: "Gemini", amount: amount{Input: math.NaN()}}},
		},
		"pos_inf_output": {
			Basis:   basis,
			At:      now,
			Windows: []window{{Pool: "Gemini", amount: amount{Output: math.Inf(1)}}},
		},
		"exceeds_1e8_usd": {
			Basis:   basis,
			At:      now,
			Windows: []window{{Pool: "Gemini", amount: amount{Input: 6e7, Output: 5e7}}},
		},
		"negative_cache": {
			Basis:   basis,
			At:      now,
			Windows: []window{{Pool: "Gemini", amount: amount{Cache: -1}}},
		},
	}
	for name, snap := range invalidSnapshots {
		t.Run("rejects_"+name+"_before_http", func(t *testing.T) {
			before := hits.Load()
			err := member.post(t.Context(), "/v1/usage", member.Upload, snap, nil)
			if !errors.Is(err, rejected) {
				t.Fatalf("%s: err = %v, want rejected", name, err)
			}
			if hits.Load() != before {
				t.Fatalf("%s: expected 0 HTTP requests for invalid snapshot, got %d", name, hits.Load()-before)
			}
		})
	}

	validSnap := &snapshot{
		Basis:   basis,
		At:      now,
		Windows: []window{{Pool: "Gemini", amount: amount{Input: 10, Output: 20}}},
	}

	t.Run("http_400_returns_rejected_not_offline", func(t *testing.T) {
		status.Store(http.StatusBadRequest)
		err := member.post(t.Context(), "/v1/usage", member.Upload, validSnap, nil)
		if !errors.Is(err, rejected) || errors.Is(err, offline) {
			t.Fatalf("HTTP 400 err = %v, want rejected (not offline)", err)
		}
	})

	t.Run("http_503_returns_offline", func(t *testing.T) {
		status.Store(http.StatusServiceUnavailable)
		err := member.post(t.Context(), "/v1/usage", member.Upload, validSnap, nil)
		if !errors.Is(err, offline) {
			t.Fatalf("HTTP 503 err = %v, want offline", err)
		}
	})
}

func TestDecodeResponsePreservesRetainedAndAutoUpgrade(t *testing.T) {
	t.Run("member_and_model_retained_preserved", func(t *testing.T) {
		raw := []byte(`{
			"group": "test-family",
			"now": 1766133480000,
			"uploadAllowed": true,
			"pools": [],
			"members": [{
				"name": "alice",
				"usage": [{
					"pool": "Gemini",
					"at": 1766133400000,
					"input": 3.0,
					"output": 4.0,
					"cache": 0.5,
					"retained": true,
					"models": [
						{"model": "gemini-4-neon", "input": 2.0, "output": 3.0, "cache": 0.5, "retained": true},
						{"model": "gemini-4-carbon", "input": 1.0, "output": 1.0, "cache": 0}
					]
				}]
			}]
		}`)
		var got familyReport
		if !decodeResponse(raw, &got) {
			t.Fatalf("decodeResponse returned false for valid familyReport")
		}
		if len(got.Members) != 1 || len(got.Members[0].Usage) != 1 {
			t.Fatalf("unexpected decoded members/usage: %+v", got.Members)
		}
		u := got.Members[0].Usage[0]
		if !u.Retained {
			t.Fatalf("expected top-level memberUse.Retained = true")
		}
		if len(u.Models) != 2 {
			t.Fatalf("len(u.Models) = %d, want 2", len(u.Models))
		}
		if !u.Models[0].Retained {
			t.Fatalf("expected model[0] (%s) Retained = true", u.Models[0].Model)
		}
		if u.Models[1].Retained {
			t.Fatalf("expected model[1] (%s) Retained = false", u.Models[1].Model)
		}

		// Verify re-encoding keeps model-level retained:true and omits false.
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("json.Marshal(got) failed: %v", err)
		}
		var roundTrip familyReport
		if !decodeResponse(encoded, &roundTrip) {
			t.Fatalf("decodeResponse failed on round-trip JSON")
		}
		rtUse := roundTrip.Members[0].Usage[0]
		if !rtUse.Retained || !rtUse.Models[0].Retained || rtUse.Models[1].Retained {
			t.Fatalf("round-trip Retained mismatch: top=%v m0=%v m1=%v", rtUse.Retained, rtUse.Models[0].Retained, rtUse.Models[1].Retained)
		}
	})

	t.Run("policy_autoUpgrade_tristate_decoding", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
			wantNil bool
			wantVal bool
		}{
			{
				name:    "omitted",
				payload: `{"intervalSeconds":300,"uploadAllowed":true}`,
				wantNil: true,
			},
			{
				name:    "true",
				payload: `{"intervalSeconds":300,"uploadAllowed":true,"autoUpgrade":true}`,
				wantVal: true,
			},
			{
				name:    "false",
				payload: `{"intervalSeconds":300,"uploadAllowed":true,"autoUpgrade":false}`,
				wantVal: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var got clientPolicy
				if !decodeResponse([]byte(tc.payload), &got) {
					t.Fatalf("decodeResponse failed for %s", tc.name)
				}
				if tc.wantNil {
					if got.AutoUpgrade != nil {
						t.Fatalf("got AutoUpgrade = %v, want nil", *got.AutoUpgrade)
					}
					return
				}
				if got.AutoUpgrade == nil || *got.AutoUpgrade != tc.wantVal {
					t.Fatalf("got AutoUpgrade = %v, want %v", got.AutoUpgrade, tc.wantVal)
				}
			})
		}
		// familyReport must remain tolerant if a server ever sends autoUpgrade, without binding or re-emitting it.
		var rep familyReport
		if !decodeResponse([]byte(`{"group":"g","now":1766133480000,"uploadAllowed":true,"autoUpgrade":false,"pools":[],"members":[]}`), &rep) {
			t.Fatalf("familyReport decodeResponse should tolerate unknown autoUpgrade")
		}
		encoded, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("marshal familyReport: %v", err)
		}
		if strings.Contains(string(encoded), `"autoUpgrade"`) {
			t.Fatalf("familyReport must not re-emit ghost field autoUpgrade: %s", encoded)
		}
	})
}

func TestAmountRetainedAggregationInAddModelAndCompactModels(t *testing.T) {
	t.Run("addModel_merges_retained_with_or", func(t *testing.T) {
		var bill amount
		bill.addModel("gemini-4-neon", amount{Input: 1.0})
		bill.addModel("gemini-4-neon", amount{Input: 2.0, Retained: true})
		bill.addModel("gemini-4-carbon", amount{Input: 1.0, Retained: true})
		bill.addModel("gemini-4-carbon", amount{Input: 2.0})
		bill.addModel("gemini-4-plain", amount{Input: 1.0})

		byName := map[string]modelAmount{}
		for _, m := range bill.Models {
			byName[m.Model] = m
		}
		if !byName["gemini-4-neon"].Retained {
			t.Fatalf("expected gemini-4-neon Retained = true after merging retained part")
		}
		if !byName["gemini-4-carbon"].Retained {
			t.Fatalf("expected gemini-4-carbon Retained = true to remain sticky")
		}
		if byName["gemini-4-plain"].Retained {
			t.Fatalf("expected gemini-4-plain Retained = false")
		}
	})

	t.Run("compactModels_preserves_retained_into_other", func(t *testing.T) {
		var bill amount
		// Model 1 is lowest spend so it will be folded into "other".
		bill.addModel("low-retained", amount{Input: 0.01, Retained: true})
		for i := 1; i <= maxBillModels+5; i++ {
			bill.addModel(fmt.Sprintf("top-model-%03d", i), amount{Input: float64(i)})
		}
		var otherFound bool
		for _, m := range bill.Models {
			if m.Model == otherModelName {
				otherFound = true
				if !m.Retained {
					t.Fatalf("expected %q bucket Retained = true after folding retained model", otherModelName)
				}
			}
		}
		if !otherFound {
			t.Fatalf("expected %q bucket after compaction", otherModelName)
		}
		if !bill.validForUpload() {
			t.Fatalf("compacted bill failed validForUpload()")
		}
	})

	t.Run("compactModels_preserves_preexisting_other_retained", func(t *testing.T) {
		var bill amount
		bill.addModel(otherModelName, amount{Input: 0.5, Retained: true})
		for i := 1; i <= maxBillModels+2; i++ {
			bill.addModel(fmt.Sprintf("m-%03d", i), amount{Input: float64(i)})
		}
		for _, m := range bill.Models {
			if m.Model == otherModelName {
				if !m.Retained {
					t.Fatalf("expected preexisting %q Retained = true to be preserved", otherModelName)
				}
				return
			}
		}
		t.Fatalf("expected %q bucket after compaction", otherModelName)
	})

	t.Run("upload_payload_omits_false_retained", func(t *testing.T) {
		snap := snapshot{
			Basis: basis,
			At:    time.Now().UnixMilli(),
			Windows: []window{{
				Pool: "Gemini",
				amount: amount{
					Input:  1.5,
					Models: []modelAmount{{Model: "gemini-4-neon", amount: amount{Input: 1.5}}},
				},
			}},
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("json.Marshal(snap) failed: %v", err)
		}
		if strings.Contains(string(raw), `"retained"`) {
			t.Fatalf("expected false Retained to be omitted from upload JSON, got %s", string(raw))
		}
	})
}

func TestDecodeResponseMemberHeartbeatFields(t *testing.T) {
	t.Run("decodes_and_roundtrips_online_lastSeen_clientState", func(t *testing.T) {
		raw := []byte(`{
			"group": "hb-family",
			"now": 1766133480000,
			"uploadAllowed": true,
			"pools": [],
			"members": [
				{
					"name": "evidence-member",
					"online": true,
					"lastSeen": 1766133360000,
					"clientState": "evidence",
					"usage": []
				},
				{
					"name": "active-member",
					"you": true,
					"online": true,
					"lastSeen": 1766133420000,
					"clientState": "sent",
					"usage": []
				},
				{
					"name": "offline-member",
					"online": false,
					"lastSeen": 1766126280000,
					"clientState": "offline",
					"usage": []
				}
			]
		}`)

		var got familyReport
		if !decodeResponse(raw, &got) {
			t.Fatalf("decodeResponse returned false for familyReport with heartbeat fields")
		}
		if len(got.Members) != 3 {
			t.Fatalf("len(got.Members) = %d, want 3", len(got.Members))
		}

		checkMember := func(idx int, wantName string, wantOnline bool, wantLastSeen int64, wantState string) {
			t.Helper()
			m := got.Members[idx]
			if m.Name != wantName {
				t.Fatalf("member[%d].Name = %q, want %q", idx, m.Name, wantName)
			}
			if m.Online == nil || *m.Online != wantOnline {
				t.Fatalf("member[%d].Online = %v, want %v", idx, m.Online, wantOnline)
			}
			if m.LastSeen != wantLastSeen {
				t.Fatalf("member[%d].LastSeen = %d, want %d", idx, m.LastSeen, wantLastSeen)
			}
			if m.ClientState != wantState {
				t.Fatalf("member[%d].ClientState = %q, want %q", idx, m.ClientState, wantState)
			}
		}

		checkMember(0, "evidence-member", true, 1766133360000, "evidence")
		checkMember(1, "active-member", true, 1766133420000, "sent")
		checkMember(2, "offline-member", false, 1766126280000, "offline")

		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("json.Marshal(got) failed: %v", err)
		}
		var roundTrip familyReport
		if !decodeResponse(encoded, &roundTrip) {
			t.Fatalf("decodeResponse failed on round-trip JSON")
		}
		if roundTrip.Members[0].Online == nil || !*roundTrip.Members[0].Online || roundTrip.Members[0].ClientState != "evidence" || roundTrip.Members[0].LastSeen != 1766133360000 {
			t.Fatalf("round-trip mismatch for evidence member: %+v", roundTrip.Members[0])
		}
		if roundTrip.Members[2].Online == nil || *roundTrip.Members[2].Online || roundTrip.Members[2].ClientState != "offline" || roundTrip.Members[2].LastSeen != 1766126280000 {
			t.Fatalf("round-trip mismatch for offline member: %+v", roundTrip.Members[2])
		}
	})

	t.Run("legacy_server_omitting_heartbeat_fields_decodes_to_nil_and_zero", func(t *testing.T) {
		raw := []byte(`{
			"group": "legacy-family",
			"now": 1766133480000,
			"uploadAllowed": true,
			"pools": [],
			"members": [
				{"name": "legacy-member", "usage": []}
			]
		}`)

		var got familyReport
		if !decodeResponse(raw, &got) {
			t.Fatalf("decodeResponse returned false for legacy familyReport")
		}
		if len(got.Members) != 1 {
			t.Fatalf("len(got.Members) = %d, want 1", len(got.Members))
		}
		m := got.Members[0]
		if m.Online != nil {
			t.Fatalf("expected Online == nil when omitted, got %v", *m.Online)
		}
		if m.LastSeen != 0 {
			t.Fatalf("expected LastSeen == 0 when omitted, got %d", m.LastSeen)
		}
		if m.ClientState != "" {
			t.Fatalf("expected ClientState == \"\" when omitted, got %q", m.ClientState)
		}

		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("json.Marshal(got) failed: %v", err)
		}
		for _, key := range []string{`"online"`, `"lastSeen"`, `"clientState"`} {
			if strings.Contains(string(encoded), key) {
				t.Fatalf("expected omitted field %s to be absent in marshaled JSON, got %s", key, string(encoded))
			}
		}
	})
}

func TestEarlyResetHeaderAndTenFieldRoundTrip(t *testing.T) {
	now := time.Now().UnixMilli()
	cycleStart := now - int64(72*time.Hour/time.Millisecond)
	earlyReset1 := now - int64(24*time.Hour/time.Millisecond)
	earlyReset2 := now - int64(6*time.Hour/time.Millisecond)
	postStart := earlyReset2
	resetAt := cycleStart + int64(168*time.Hour/time.Millisecond)
	usedVal := 12.5
	obsUSD := 48.25

	wantReport := familyReport{
		Group:         "EarlyReset-Group",
		Now:           now,
		UploadAllowed: true,
		Pools: []memberPool{{
			Name:            "Gemini",
			Start:           postStart,
			CycleStart:      cycleStart,
			Used:            &usedVal,
			Read:            now - 60_000,
			Reset:           resetAt,
			EarlyResetCount: 2,
			EarlyResetAt:    earlyReset2,
			EarlyResets:     []int64{earlyReset1, earlyReset2},
			Observations: []quotaObservation{{
				At:   postStart + 60_000,
				Used: 12.5,
				USD:  &obsUSD,
			}},
			CycleObservations: []quotaObservation{
				{At: cycleStart + 60_000, Used: 35.0, USD: &obsUSD},
				{At: postStart + 60_000, Used: 12.5, USD: &obsUSD},
			},
			UsageTimeline: []memberPoint{{
				At:          postStart + 60_000,
				USD:         10.0,
				DeltaUSD:    10.0,
				TotalTokens: 1_000_000,
			}},
			CycleUsageTimeline: []memberPoint{
				{At: cycleStart + 60_000, USD: 38.25, DeltaUSD: 38.25, TotalTokens: 4_000_000},
				{At: postStart + 60_000, USD: 48.25, DeltaUSD: 10.0, TotalTokens: 5_000_000},
			},
		}},
		Members: []memberRow{{
			Name: "林尘",
			You:  true,
			Usage: []memberUse{{
				Pool:                    "Gemini",
				At:                      now - 60_000,
				TotalTokens:             1_000_000,
				TimelineSource:          "buckets",
				Timeline:                []memberPoint{{At: postStart + 60_000, USD: 10.0, DeltaUSD: 10.0, TotalTokens: 1_000_000}},
				PreReset:                &amount{Input: 12.0, Output: 20.25, Cache: 6.0, Unpriced: 2, Incomplete: true},
				PreResetTokens:          4_000_000,
				PreResetEstimatedTokens: true,
				CycleTimeline: []memberPoint{
					{At: cycleStart + 60_000, USD: 38.25, DeltaUSD: 38.25, TotalTokens: 4_000_000, EstimatedTokens: true},
					{At: postStart + 60_000, USD: 48.25, DeltaUSD: 10.0, TotalTokens: 5_000_000, EstimatedTokens: true},
				},
				amount: amount{Input: 4.0, Output: 5.0, Cache: 1.0},
			}},
		}},
	}
	payloadBytes, err := json.Marshal(wantReport)
	if err != nil {
		t.Fatalf("marshal wantReport: %v", err)
	}

	gotHeaders := map[string]string{}
	gotPresence := map[string]string{}
	grant := permit{Salt: "salt", Code: "code", From: cycleStart, Until: resetAt}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.Path == "/v1/check" && r.Header.Get("Accept") == reportMediaType {
			key = "/v1/check:report"
		}
		gotHeaders[key] = r.Header.Get(hdrEarlyReset)
		gotPresence[key] = r.Header.Get(hdrPresence)
		if r.URL.Path == "/v1/check" {
			if r.Header.Get("Accept") == reportMediaType {
				w.Header().Set("Content-Type", reportMediaType)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payloadBytes)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(grant)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	member := membership{
		Server: server.URL,
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("a", 64),
		},
	}

	snap := &snapshot{
		Basis: basis,
		At:    now,
		Windows: []window{{
			Pool:   "Gemini",
			amount: amount{Input: 1.0, Output: 2.0, Cache: 0.5},
		}},
	}
	if err := member.request(t.Context(), "/v1/usage", member.Upload, snap, nil, false, false); err != nil {
		t.Fatalf("/v1/usage request failed: %v", err)
	}
	if gotHeaders["/v1/usage"] != "" || gotPresence["/v1/usage"] != "" {
		t.Fatalf("/v1/usage capability headers = (earlyReset=%q, presence=%q), want empty", gotHeaders["/v1/usage"], gotPresence["/v1/usage"])
	}

	if err := member.check(t.Context()); err != nil {
		t.Fatalf("permit /v1/check failed: %v", err)
	}
	if gotHeaders["/v1/check"] != "" || gotPresence["/v1/check"] != "" {
		t.Fatalf("permit /v1/check capability headers = (earlyReset=%q, presence=%q), want empty", gotHeaders["/v1/check"], gotPresence["/v1/check"])
	}

	var decoded familyReport
	if err := member.request(t.Context(), "/v1/check", member.Upload, nil, &decoded, false, true); err != nil {
		t.Fatalf("/v1/check request failed: %v", err)
	}
	if gotHeaders["/v1/check:report"] != "1" {
		t.Fatalf("/v1/check:report %s = %q, want \"1\"", hdrEarlyReset, gotHeaders["/v1/check:report"])
	}
	if gotPresence["/v1/check:report"] != "1" {
		t.Fatalf("/v1/check:report %s = %q, want \"1\"", hdrPresence, gotPresence["/v1/check:report"])
	}

	if len(decoded.Pools) != 1 || len(decoded.Members) != 1 || len(decoded.Members[0].Usage) != 1 {
		t.Fatalf("unexpected decoded structure: %+v", decoded)
	}
	pool := decoded.Pools[0]
	if pool.CycleStart != cycleStart || pool.EarlyResetCount != 2 || pool.EarlyResetAt != earlyReset2 ||
		len(pool.EarlyResets) != 2 || pool.EarlyResets[0] != earlyReset1 || pool.EarlyResets[1] != earlyReset2 ||
		len(pool.CycleObservations) != 2 || len(pool.CycleUsageTimeline) != 2 {
		t.Fatalf("memberPool 6 early-reset fields mismatch: %+v", pool)
	}
	use := decoded.Members[0].Usage[0]
	if use.PreReset == nil || use.PreReset.Input != 12.0 || use.PreReset.Output != 20.25 || use.PreReset.Cache != 6.0 ||
		use.PreReset.Unpriced != 2 || !use.PreReset.Incomplete ||
		use.PreResetTokens != 4_000_000 || !use.PreResetEstimatedTokens || len(use.CycleTimeline) != 2 {
		t.Fatalf("memberUse 4 early-reset fields mismatch: %+v", use)
	}

	// Legacy server response omitting all 10 early-reset fields decodes cleanly to zero values.
	legacyJSON := `{"group":"Legacy","now":` + fmt.Sprintf("%d", now) + `,"uploadAllowed":true,"pools":[{"name":"Gemini","read":` + fmt.Sprintf("%d", now) + `,"reset":` + fmt.Sprintf("%d", resetAt) + `}],"members":[{"name":"小林","usage":[{"pool":"Gemini","at":` + fmt.Sprintf("%d", now) + `,"input":1,"output":2,"cache":0}]}]}`
	var legacy familyReport
	if !decodeResponse([]byte(legacyJSON), &legacy) {
		t.Fatalf("decodeResponse failed on legacy payload")
	}
	if legacy.Pools[0].CycleStart != 0 || legacy.Pools[0].EarlyResetCount != 0 || legacy.Pools[0].EarlyResetAt != 0 ||
		len(legacy.Pools[0].EarlyResets) != 0 || len(legacy.Pools[0].CycleObservations) != 0 || len(legacy.Pools[0].CycleUsageTimeline) != 0 {
		t.Fatalf("expected zero early-reset pool fields for legacy payload, got %+v", legacy.Pools[0])
	}
	if legacy.Members[0].Usage[0].PreReset != nil || legacy.Members[0].Usage[0].PreResetTokens != 0 ||
		legacy.Members[0].Usage[0].PreResetEstimatedTokens || len(legacy.Members[0].Usage[0].CycleTimeline) != 0 {
		t.Fatalf("expected zero early-reset memberUse fields for legacy payload, got %+v", legacy.Members[0].Usage[0])
	}

	// Strict decoding contract for local membership.dat remains intact.
	var strictMember membership
	if strict([]byte(`{"Server":"https://example.test","unknownFutureField":true}`), &strictMember) {
		t.Fatalf("strict() must continue rejecting unknown fields for membership.dat")
	}
}
