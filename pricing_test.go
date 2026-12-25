package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadPricesRejectsInvalidRatesAndOversizedOrSymlinkFiles(t *testing.T) {
	bundled := loadPrices(t.TempDir())
	wantNeon := bundled.forCall(call{Model: "gemini-4-neon"})
	wantSonnet := bundled.forCall(call{Model: "claude-sonnet-5"})
	wantGPT := bundled.forCall(call{Model: "gpt-5.4"})
	wantPro := bundled.forCall(call{Model: "gemini-3.1-pro-preview"})

	t.Run("invalid_rates_fall_back_to_bundled_while_valid_new_model_loads", func(t *testing.T) {
		cache := t.TempDir()
		modelsJSON := `{
			"google": {"models": {
				"gemini-4-neon": {"cost": {"input": -1, "output": 15}},
				"gemini-3.1-pro-preview": {
					"cost": {
						"input": 2,
						"output": 12,
						"cache_read": 0.2,
						"tiers": [
							{"input": -4, "output": 18, "tier": {"size": 200000, "type": "context"}}
						]
					}
				},
				"gemini-custom-valid": {"cost": {"input": 1.2, "output": 6.0, "cache_read": 0.12}}
			}},
			"anthropic": {"models": {
				"claude-sonnet-5": {"cost": {"input": 1e-9, "output": 10}},
				"claude-huge-poison": {"cost": {"input": 50000, "output": 50000}}
			}},
			"openai": {"models": {
				"gpt-5.4": {"cost": {"input": 2.5, "output": 15, "cache_read": -0.25}},
				"gpt-extreme-tier": {
					"cost": {
						"input": 2,
						"output": 10,
						"tiers": [
							{"input": 1e9, "output": 1e9, "tier": {"size": 100000, "type": "context"}}
						]
					}
				}
			}}
		}`
		if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
			t.Fatal(err)
		}
		prices := loadPrices(cache)

		if got := prices.forCall(call{Model: "gemini-4-neon"}); got != wantNeon {
			t.Fatalf("negative input overwrote gemini-4-neon: got %+v, want %+v", got, wantNeon)
		}
		if got := prices.forCall(call{Model: "claude-sonnet-5"}); got != wantSonnet {
			t.Fatalf("tiny positive rate overwrote claude-sonnet-5: got %+v, want %+v", got, wantSonnet)
		}
		if got := prices.forCall(call{Model: "gpt-5.4"}); got != wantGPT {
			t.Fatalf("negative cache_read overwrote gpt-5.4: got %+v, want %+v", got, wantGPT)
		}
		if got := prices.forCall(call{Model: "gemini-3.1-pro-preview"}); got != wantPro {
			t.Fatalf("negative tier overwrote gemini-3.1-pro-preview: got %+v, want %+v", got, wantPro)
		}
		if got := prices.forCall(call{Model: "claude-huge-poison"}); got != (rate{}) {
			t.Fatalf("oversized rate model should be rejected, got %+v", got)
		}
		if got := prices.forCall(call{Model: "gpt-extreme-tier"}); got != (rate{}) {
			t.Fatalf("oversized tier model should be rejected, got %+v", got)
		}
		if got := prices.forCall(call{Model: "gemini-custom-valid"}); got.Input != 1.2 || got.Output != 6.0 || got.Read != 0.12 {
			t.Fatalf("valid new model should load from models.json, got %+v", got)
		}
	})

	t.Run("oversized_models_json_falls_back_to_bundled", func(t *testing.T) {
		cache := t.TempDir()
		padding := strings.Repeat(" ", int(maxModelsJSONBytes)+64)
		body := `{"google":{"models":{"gemini-oversized-only":{"cost":{"input":1,"output":5}}}}}` + padding
		if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		prices := loadPrices(cache)
		if got := prices.forCall(call{Model: "gemini-oversized-only"}); got != (rate{}) {
			t.Fatalf("oversized models.json should be ignored, got %+v", got)
		}
		if got := prices.forCall(call{Model: "gemini-4-neon"}); got != wantNeon {
			t.Fatalf("bundled fallback missing for gemini-4-neon: got %+v, want %+v", got, wantNeon)
		}
	})

	t.Run("symlink_models_json_ignored", func(t *testing.T) {
		cache := t.TempDir()
		target := filepath.Join(t.TempDir(), "real-models.json")
		body := `{"google":{"models":{"gemini-symlink-only":{"cost":{"input":1,"output":5}}}}}`
		if err := os.WriteFile(target, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(cache, "models.json")); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		prices := loadPrices(cache)
		if got := prices.forCall(call{Model: "gemini-symlink-only"}); got != (rate{}) {
			t.Fatalf("symlink models.json should be ignored, got %+v", got)
		}
	})

	t.Run("cache_reuse_and_invalidation", func(t *testing.T) {
		cache := t.TempDir()
		modelsPath := filepath.Join(cache, "models.json")
		v1 := `{"google":{"models":{"gemini-cache-test":{"cost":{"input":1,"output":5}}}}}`
		if err := os.WriteFile(modelsPath, []byte(v1), 0600); err != nil {
			t.Fatal(err)
		}
		p1 := loadPrices(cache)
		if r := p1.forCall(call{Model: "gemini-cache-test"}); r.Input != 1 || r.Output != 5 {
			t.Fatalf("v1 load mismatch: %+v", r)
		}
		// Second load with same mtime and size hits cache.
		p2 := loadPrices(cache)
		if r := p2.forCall(call{Model: "gemini-cache-test"}); r.Input != 1 || r.Output != 5 {
			t.Fatalf("cached load mismatch: %+v", r)
		}
		// Update content + mtime and verify cache refreshes.
		v2 := `{"google":{"models":{"gemini-cache-test":{"cost":{"input":2.5,"output":12.5}}}}}`
		if err := os.WriteFile(modelsPath, []byte(v2), 0600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(modelsPath, future, future); err != nil {
			t.Fatal(err)
		}
		p3 := loadPrices(cache)
		if r := p3.forCall(call{Model: "gemini-cache-test"}); r.Input != 2.5 || r.Output != 12.5 {
			t.Fatalf("refreshed load mismatch: %+v", r)
		}
	})
}

func TestPricingNaNInfAndOverflowGuards(t *testing.T) {
	poison := catalog{
		"gemini-nan":      {rate: rate{Input: math.NaN(), Output: 10}},
		"gemini-pos-inf":  {rate: rate{Input: math.Inf(1), Output: 10}},
		"gemini-neg-inf":  {rate: rate{Input: 2, Output: math.Inf(-1)}},
		"gemini-neg":      {rate: rate{Input: -2, Output: 10}},
		"gemini-huge":     {rate: rate{Input: 1e308, Output: 1e308}},
		"gemini-bad-tier": {rate: rate{Input: 2, Output: 10}, Tiers: []json.RawMessage{json.RawMessage(`{"input":1e9,"output":10,"tier":{"size":1000,"type":"context"}}`)}},
	}

	for _, name := range []string{"gemini-nan", "gemini-pos-inf", "gemini-neg-inf", "gemini-neg", "gemini-huge", "gemini-bad-tier"} {
		var bill amount
		row := call{Model: name, tokens: tokens{Input: 5000, Output: 1000}}
		if got := poison.forCall(row); got != (rate{}) {
			t.Fatalf("forCall(%s) = %+v, want zero rate", name, got)
		}
		part, ok := bill.addPart(row, poison)
		if ok || part.total() != 0 || bill.Unpriced != 1 || math.IsNaN(bill.total()) || math.IsInf(bill.total(), 0) {
			t.Fatalf("addPart(%s) corrupted bill: ok=%v part=%+v bill=%+v", name, ok, part, bill)
		}
	}
}
