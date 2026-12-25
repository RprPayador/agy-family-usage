package main

import (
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
