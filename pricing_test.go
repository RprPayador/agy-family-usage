package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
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

	t.Run("large_valid_models_json_over_8mib_loads", func(t *testing.T) {
		if maxModelsJSONBytes < 16<<20 {
			t.Fatalf("maxModelsJSONBytes=%d is too small for real >8 MiB models.json caches", maxModelsJSONBytes)
		}
		cache := t.TempDir()
		// Real ~/.cache/magpie/models.json exceeds 7 MiB; verify >8 MiB loads cleanly.
		padding := strings.Repeat(" ", (9<<20)+128)
		body := `{"google":{"models":{"gemini-large-valid":{"cost":{"input":1.5,"output":7.5,"cache_read":0.15}}}}}` + padding
		if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		prices := loadPrices(cache)
		if got := prices.forCall(call{Model: "gemini-large-valid"}); got.Input != 1.5 || got.Output != 7.5 || got.Read != 0.15 {
			t.Fatalf("valid >8 MiB models.json should load cleanly, got %+v", got)
		}
	})

	t.Run("oversized_models_json_falls_back_to_bundled", func(t *testing.T) {
		orig := maxModelsJSONBytes
		maxModelsJSONBytes = 1 << 20
		t.Cleanup(func() { maxModelsJSONBytes = orig })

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

func TestLoadPricesPreservesTiersAcrossAllBundledTieredModels(t *testing.T) {
	bundled := loadPrices(t.TempDir())

	type rawTier struct {
		Above int64 `json:"above"`
		Tier  struct {
			Type string `json:"type"`
			Size int64  `json:"size"`
		} `json:"tier"`
	}
	type rawModel struct {
		Input      float64           `json:"input"`
		Output     float64           `json:"output"`
		CacheRead  float64           `json:"cache_read"`
		CacheWrite float64           `json:"cache_write"`
		Tiers      []json.RawMessage `json:"tiers"`
	}
	var flat map[string]rawModel
	if err := json.Unmarshal(bundledPrices, &flat); err != nil {
		t.Fatalf("unmarshal bundled prices.json: %v", err)
	}

	// Build a models.json that overrides every bundled tiered model WITHOUT a tiers field.
	vendors := map[string]map[string]any{
		"google":    {"models": map[string]any{}},
		"anthropic": {"models": map[string]any{}},
		"openai":    {"models": map[string]any{}},
	}
	tieredThresholds := map[string]int64{}
	for id, m := range flat {
		if len(m.Tiers) == 0 {
			continue
		}
		var maxAbove int64
		for _, raw := range m.Tiers {
			var tier rawTier
			if err := json.Unmarshal(raw, &tier); err != nil {
				t.Fatalf("unmarshal tier for %s: %v", id, err)
			}
			above := tier.Above
			if tier.Tier.Size > 0 {
				above = tier.Tier.Size
			}
			if above > maxAbove {
				maxAbove = above
			}
		}
		tieredThresholds[id] = maxAbove

		var vendor string
		switch {
		case strings.HasPrefix(id, "gemini-"):
			vendor = "google"
		case strings.HasPrefix(id, "claude-"):
			vendor = "anthropic"
		case strings.HasPrefix(id, "gpt-"):
			vendor = "openai"
		default:
			t.Fatalf("unexpected vendor prefix for tiered model %q", id)
		}
		cost := map[string]any{
			"input":  m.Input,
			"output": m.Output,
		}
		if m.CacheRead > 0 {
			cost["cache_read"] = m.CacheRead
		}
		if m.CacheWrite > 0 {
			cost["cache_write"] = m.CacheWrite
		}
		vendors[vendor]["models"].(map[string]any)[id] = map[string]any{"cost": cost}
	}

	if len(tieredThresholds) != 28 {
		t.Fatalf("bundled tiered model count: got %d, want 28", len(tieredThresholds))
	}

	cache := t.TempDir()
	rawOverride, err := json.Marshal(vendors)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "models.json"), rawOverride, 0600); err != nil {
		t.Fatal(err)
	}

	merged := loadPrices(cache)
	for id, threshold := range tieredThresholds {
		overCall := call{Model: id, tokens: tokens{Input: threshold + 1}}
		want := bundled.forCall(overCall)
		got := merged.forCall(overCall)
		if got != want {
			t.Errorf("model %s above %d: got %+v, want %+v", id, threshold, got, want)
		}
		baseCall := call{Model: id, tokens: tokens{Input: threshold}}
		baseRate := bundled.forCall(baseCall)
		if got.Input <= baseRate.Input {
			t.Errorf("model %s above %d did not step up from base rate %+v: got %+v", id, threshold, baseRate, got)
		}
	}

	// External models.json tiers must NOT override bundled models (e.g. gpt-5.4),
	// while valid unknown models may still define explicit tiers.
	explicitCache := t.TempDir()
	explicitJSON := `{
		"openai": {"models": {
			"gpt-5.4": {"cost": {
				"input": 2.5,
				"output": 15,
				"cache_read": 0.25,
				"tiers": [{"above": 150000, "input": 7.5, "output": 30, "cache_read": 0.75}]
			}},
			"gpt-future-tiered": {"cost": {
				"input": 2.5,
				"output": 15,
				"cache_read": 0.25,
				"tiers": [{"above": 150000, "input": 7.5, "output": 30, "cache_read": 0.75}]
			}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(explicitCache, "models.json"), []byte(explicitJSON), 0600); err != nil {
		t.Fatal(err)
	}
	explicitPrices := loadPrices(explicitCache)
	wantGPTAt160k := bundled.forCall(call{Model: "gpt-5.4", tokens: tokens{Input: 160_000}})
	gotBundled := explicitPrices.forCall(call{Model: "gpt-5.4", tokens: tokens{Input: 160_000}})
	if gotBundled != wantGPTAt160k {
		t.Fatalf("external models.json overrode bundled gpt-5.4 tiers: got %+v, want %+v", gotBundled, wantGPTAt160k)
	}
	gotUnknownTier := explicitPrices.forCall(call{Model: "gpt-future-tiered", tokens: tokens{Input: 160_000}})
	if gotUnknownTier.Input != 7.5 || gotUnknownTier.Output != 30 || gotUnknownTier.Read != 0.75 {
		t.Fatalf("unknown model explicit tiers not applied: got %+v", gotUnknownTier)
	}
}

func TestContextOver200kFallbackAndTierPriority(t *testing.T) {
	// 1. External model with context_over_200k and no tiers uses context_over_200k above 200,000.
	cache := t.TempDir()
	modelsJSON := `{
		"openai": {"models": {
			"gpt-custom-200k": {"cost": {
				"input": 2,
				"output": 10,
				"cache_read": 0.2,
				"cache_write": 2.5,
				"context_over_200k": {
					"input": 4,
					"output": 20,
					"cache_read": 0.4,
					"cache_write": 5
				}
			}},
			"gpt-custom-invalid-tier": {"cost": {
				"input": 2,
				"output": 10,
				"tiers": [{"tier": {"type": "batch", "size": 1000}, "input": 99}],
				"context_over_200k": {
					"input": 5,
					"output": 25
				}
			}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
		t.Fatal(err)
	}
	prices := loadPrices(cache)

	// Exactly 200,000 prompt tokens (Input + Read + Write) stays on base rate.
	at200k := prices.forCall(call{Model: "gpt-custom-200k", tokens: tokens{Input: 100_000, Read: 80_000, Write: 20_000}})
	if at200k.Input != 2 || at200k.Output != 10 || at200k.Read != 0.2 || at200k.Write != 2.5 || at200k.Hour != 2.5 {
		t.Fatalf("gpt-custom-200k at 200,000: got %+v, want base rate", at200k)
	}
	// 200,001 prompt tokens falls back to context_over_200k.
	over200k := prices.forCall(call{Model: "gpt-custom-200k", tokens: tokens{Input: 100_001, Read: 80_000, Write: 20_000}})
	if over200k.Input != 4 || over200k.Output != 20 || over200k.Read != 0.4 || over200k.Write != 5 || over200k.Hour != 5 {
		t.Fatalf("gpt-custom-200k at 200,001: got %+v, want context_over_200k rate", over200k)
	}
	// Non-context tier is ignored, so context_over_200k fallback still activates above 200,000.
	invalidTierOver := prices.forCall(call{Model: "gpt-custom-invalid-tier", tokens: tokens{Input: 200_001}})
	if invalidTierOver.Input != 5 || invalidTierOver.Output != 25 {
		t.Fatalf("gpt-custom-invalid-tier at 200,001: got %+v, want context_over_200k rate", invalidTierOver)
	}

	// 2. All 24 bundled GPT models with both 272k tiers and context_over_200k must
	// strictly prefer tiers: 250,000 tokens stays on base rate, 272,001 uses 272k tier.
	var raw map[string]price
	if err := json.Unmarshal(bundledPrices, &raw); err != nil {
		t.Fatal(err)
	}
	gpt272kCount := 0
	for id, p := range raw {
		if !strings.HasPrefix(id, "gpt-") || len(p.Tiers) == 0 || len(p.ContextOver200k) == 0 {
			continue
		}
		gpt272kCount++
		base := prices.forCall(call{Model: id, tokens: tokens{Input: 100_000}})
		at250k := prices.forCall(call{Model: id, tokens: tokens{Input: 250_000}})
		if at250k != base {
			t.Errorf("%s at 250,000 should remain at base rate %+v, got %+v", id, base, at250k)
		}
		over272k := prices.forCall(call{Model: id, tokens: tokens{Input: 272_001}})
		if over272k.Input <= base.Input {
			t.Errorf("%s at 272,001 should use 272k tier (> %v), got %+v", id, base.Input, over272k)
		}
	}
	if gpt272kCount != 24 {
		t.Fatalf("bundled 272k GPT models with context_over_200k: got %d, want 24", gpt272kCount)
	}
}

func TestBundledClaudePricesHaveExplicitOneHourCacheWrite(t *testing.T) {
	var raw map[string]struct {
		Input        float64 `json:"input"`
		CacheWrite   float64 `json:"cache_write"`
		CacheWrite1h float64 `json:"cache_write_1h"`
		Tiers        []struct {
			Input        float64 `json:"input"`
			CacheWrite   float64 `json:"cache_write"`
			CacheWrite1h float64 `json:"cache_write_1h"`
		} `json:"tiers"`
	}
	if err := json.Unmarshal(bundledPrices, &raw); err != nil {
		t.Fatalf("unmarshal bundled prices.json: %v", err)
	}

	claudeCount := 0
	for id, entry := range raw {
		if !strings.Contains(strings.ToLower(id), "claude") {
			continue
		}
		claudeCount++
		if entry.CacheWrite <= 0 {
			t.Fatalf("expected %s to have cache_write > 0", id)
		}
		want := 2 * entry.Input
		if math.Abs(entry.CacheWrite1h-want) > 1e-9 {
			t.Errorf("%s bundled cache_write_1h = %v, want %v (2 * %v)", id, entry.CacheWrite1h, want, entry.Input)
		}
	}
	if claudeCount != 18 {
		t.Fatalf("bundled Claude model count: got %d, want 18", claudeCount)
	}

	haiku := raw["claude-haiku-5-5"]
	if len(haiku.Tiers) != 1 || haiku.Tiers[0].CacheWrite1h != 1 {
		t.Fatalf("claude-haiku-5-5 bundled tier cache_write_1h mismatch: %+v", haiku.Tiers)
	}

	prices := loadPrices(t.TempDir())
	under100k := prices.forCall(call{Model: "claude-haiku-5-5", tokens: tokens{Input: 100_000}})
	if math.Abs(under100k.Hour-0.2) > 1e-9 {
		t.Fatalf("claude-haiku-5-5 <=100k Hour = %v, want 0.2", under100k.Hour)
	}
	over100k := prices.forCall(call{Model: "claude-haiku-5-5", tokens: tokens{Input: 100_001}})
	if math.Abs(over100k.Hour-1.0) > 1e-9 {
		t.Fatalf("claude-haiku-5-5 >100k Hour = %v, want 1.0", over100k.Hour)
	}
}

func TestClaudeDynamicOneHourCacheWriteAndNonClaudeExclusion(t *testing.T) {
	cache := t.TempDir()
	modelsJSON := `{
		"anthropic": {"models": {
			"claude-future-6": {"cost": {
				"input": 6,
				"output": 30,
				"cache_read": 0.6,
				"cache_write": 7.5,
				"tiers": [
					{"above": 100000, "input": 12, "output": 60, "cache_read": 1.2, "cache_write": 15}
				]
			}},
			"claude-future-200k": {"cost": {
				"input": 3,
				"output": 15,
				"cache_write": 3.75,
				"cache_write_1h": 6,
				"context_over_200k": {
					"input": 6,
					"output": 30,
					"cache_write": 7.5
				}
			}},
			"claude-opus-5-6": {"cost": {
				"input": 6,
				"output": 30,
				"cache_read": 0.3,
				"cache_write": 7.5
			}},
			"claude-sonnet-5-6": {"cost": {
				"input": 2,
				"output": 10,
				"cache_read": 0.1,
				"cache_write": 2.5,
				"cache_write_1h": 9.9
			}},
			"claude-future-explicit-1h": {"cost": {
				"input": 2,
				"output": 10,
				"cache_read": 0.1,
				"cache_write": 2.5,
				"cache_write_1h": 9.9
			}},
			"claude-no-cache-write": {"cost": {
				"input": 4,
				"output": 20
			}}
		}},
		"openai": {"models": {
			"gpt-6-astra": {"cost": {
				"input": 10,
				"output": 50,
				"cache_read": 1,
				"cache_write": 12.5
			}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
		t.Fatal(err)
	}
	prices := loadPrices(cache)

	// New Claude model without cache_write_1h derives 2 * Input for both base and tier.
	baseFuture := prices.forCall(call{Model: "claude-future-6", tokens: tokens{Input: 50_000}})
	if baseFuture.Hour != 12 {
		t.Fatalf("claude-future-6 base Hour = %v, want 12", baseFuture.Hour)
	}
	tierFuture := prices.forCall(call{Model: "claude-future-6", tokens: tokens{Input: 150_000}})
	if tierFuture.Hour != 24 {
		t.Fatalf("claude-future-6 tier Hour = %v, want 24", tierFuture.Hour)
	}

	// Claude model with context_over_200k lacking cache_write_1h derives 2 * tier Input (not stale base Hour).
	over200kClaude := prices.forCall(call{Model: "claude-future-200k", tokens: tokens{Input: 200_001}})
	if over200kClaude.Hour != 12 {
		t.Fatalf("claude-future-200k >200k Hour = %v, want 12", over200kClaude.Hour)
	}

	// Bundled claude-opus-5-6 must keep its authoritative bundled rates (4/20/0.2/5/8)
	// and must not be overwritten by external models.json (6/30).
	bundledOpus := prices.forCall(call{Model: "claude-opus-5-6"})
	if bundledOpus.Input != 4 || bundledOpus.Output != 20 || bundledOpus.Hour != 8 {
		t.Fatalf("external models.json overwrote bundled claude-opus-5-6: got %+v, want Input=4 Output=20 Hour=8", bundledOpus)
	}

	// Case-insensitive display/alias model lookup also preserves bundled rates.
	upperOpus := prices.forCall(call{Model: "Claude Opus 5.6 (High)"})
	if upperOpus.Input != 4 || upperOpus.Hour != 8 {
		t.Fatalf("Claude Opus 5.6 (High) = %+v, want Input=4 Hour=8", upperOpus)
	}

	// Bundled claude-sonnet-5-6 must keep bundled cache_write_1h (4), not external 9.9.
	bundledSonnet := prices.forCall(call{Model: "claude-sonnet-5-6"})
	if bundledSonnet.Hour != 4 {
		t.Fatalf("external models.json overwrote bundled claude-sonnet-5-6 Hour: got %v, want 4", bundledSonnet.Hour)
	}

	// Explicit non-zero cache_write_1h on an unknown Claude model must take precedence over 2 * Input.
	explicitFuture := prices.forCall(call{Model: "claude-future-explicit-1h"})
	if explicitFuture.Hour != 9.9 {
		t.Fatalf("explicit cache_write_1h on unknown Claude model: got %v, want 9.9", explicitFuture.Hour)
	}

	// Claude model without cache_write must NOT derive cache_write_1h.
	noWrite := prices.forCall(call{Model: "claude-no-cache-write"})
	if noWrite.Hour != 0 {
		t.Fatalf("claude-no-cache-write Hour = %v, want 0", noWrite.Hour)
	}

	// Non-Claude models (e.g. gpt-6-astra) keep Hour == Write for both base and 272k tier.
	gptBase := prices.forCall(call{Model: "gpt-6-astra", tokens: tokens{Input: 100_000}})
	if gptBase.Hour != 12.5 {
		t.Fatalf("gpt-6-astra base Hour = %v, want 12.5 (Write)", gptBase.Hour)
	}
	gptTier := prices.forCall(call{Model: "gpt-6-astra", tokens: tokens{Input: 300_000}})
	if gptTier.Hour != 25 {
		t.Fatalf("gpt-6-astra >272k Hour = %v, want 25 (tier Write)", gptTier.Hour)
	}

	// Verify end-to-end USD calculation in addPart() with 1h cache write tokens for
	// both an unknown model (derived 2 * Input = 12) and a bundled model (8).
	var bill amount
	part, ok := bill.addPart(call{
		Model: "claude-future-6",
		tokens: tokens{
			Input:  100_000,
			Output: 10_000,
			Write:  1_000_000,
			Hour:   1_000_000,
		},
	}, prices)
	// prompt = Input (100k) + Write (1M) = 1.1M > 100k tier (Input: 12, Output: 60, derived Hour: 24)
	// Input: 0.1M * 12 = 1.2, Output: 0.01M * 60 = 0.6, Cache(1h): 1M * 24 = 24.0 -> total 25.8
	if !ok || math.Abs(part.Cache-24.0) > 1e-9 || math.Abs(part.total()-25.8) > 1e-9 {
		t.Fatalf("addPart 1h cache write mismatch (claude-future-6): ok=%v part=%+v", ok, part)
	}
	bundledPart, ok := bill.addPart(call{
		Model: "claude-opus-5-6",
		tokens: tokens{
			Input:  100_000,
			Output: 10_000,
			Write:  1_000_000,
			Hour:   1_000_000,
		},
	}, prices)
	// Input: 0.1M * 4 = 0.4, Output: 0.01M * 20 = 0.2, Cache(1h): 1M * 8 = 8.0 -> total 8.6
	if !ok || math.Abs(bundledPart.Cache-8.0) > 1e-9 || math.Abs(bundledPart.total()-8.6) > 1e-9 {
		t.Fatalf("addPart 1h cache write mismatch (bundled claude-opus-5-6): ok=%v part=%+v", ok, bundledPart)
	}
}

func TestLoadPricesBundledPrecedenceOverExternalModels(t *testing.T) {
	bundled := loadPrices(t.TempDir())
	cache := t.TempDir()

	// Write an external models.json that attempts to poison known bundled models
	// with valid-range extreme rates (0.0001 and 10000), altered cache rates, and
	// altered tiers, alongside valid and invalid unknown models.
	modelsJSON := `{
		"google": {"models": {
			"gemini-4-neon": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"gemini-3.1-pro-preview": {"cost": {
				"input": 10000,
				"output": 10000,
				"cache_read": 10000,
				"tiers": [{"input": 0.0001, "output": 0.0001, "tier": {"size": 1000, "type": "context"}}]
			}},
			"gemini-future-new": {"cost": {"input": 1.8, "output": 9.0, "cache_read": 0.18}}
		}},
		"anthropic": {"models": {
			"claude-opus-5-6": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001, "cache_write": 0.0001, "cache_write_1h": 0.0001}},
			"claude-sonnet-5": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000, "cache_write": 10000, "cache_write_1h": 10000}},
			"claude-future-new": {"cost": {"input": 3.5, "output": 17.5, "cache_read": 0.35, "cache_write": 4.375}},
			"claude-future-invalid": {"cost": {"input": 50000, "output": 50000}}
		}},
		"openai": {"models": {
			"gpt-5.4": {"cost": {
				"input": 0.0001,
				"output": 0.0001,
				"cache_read": 0.0001,
				"tiers": [{"above": 1000, "input": 0.0001, "output": 0.0001, "cache_read": 0.0001}]
			}},
			"gpt-future-new": {"cost": {"input": 2.2, "output": 11.0, "cache_read": 0.22}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
		t.Fatal(err)
	}

	prices := loadPrices(cache)

	// Every known bundled model must match bundled prices.json exactly (base and tiered).
	for _, tc := range []call{
		{Model: "gemini-4-neon"},
		{Model: "gemini-3.1-pro-preview", tokens: tokens{Input: 50_000}},
		{Model: "gemini-3.1-pro-preview", tokens: tokens{Input: 250_000}},
		{Model: "claude-opus-5-6"},
		{Model: "claude-sonnet-5"},
		{Model: "gpt-5.4", tokens: tokens{Input: 50_000}},
		{Model: "gpt-5.4", tokens: tokens{Input: 300_000}},
	} {
		want := bundled.forCall(tc)
		got := prices.forCall(tc)
		if got != want {
			t.Errorf("bundled model %s (input=%d) was altered by models.json: got %+v, want %+v", tc.Model, tc.Input, got, want)
		}
	}

	// Valid unknown models must still be supplemented from models.json.
	if got := prices.forCall(call{Model: "gemini-future-new"}); got.Input != 1.8 || got.Output != 9.0 || got.Read != 0.18 {
		t.Fatalf("unknown gemini-future-new not loaded: got %+v", got)
	}
	if got := prices.forCall(call{Model: "claude-future-new"}); got.Input != 3.5 || got.Output != 17.5 || got.Read != 0.35 || got.Write != 4.375 || got.Hour != 7.0 {
		t.Fatalf("unknown claude-future-new not loaded: got %+v", got)
	}
	if got := prices.forCall(call{Model: "gpt-future-new"}); got.Input != 2.2 || got.Output != 11.0 || got.Read != 0.22 {
		t.Fatalf("unknown gpt-future-new not loaded: got %+v", got)
	}

	// Invalid unknown models must still be rejected.
	if got := prices.forCall(call{Model: "claude-future-invalid"}); got != (rate{}) {
		t.Fatalf("invalid unknown model should be rejected, got %+v", got)
	}
}

func TestLayoutIgnoresXDGCacheHomeForPricing(t *testing.T) {
	home := t.TempDir()
	xdgCache := t.TempDir()

	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
		t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	} else {
		t.Setenv("HOME", home)
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", "")
	t.Setenv("XDG_CACHE_HOME", xdgCache)

	// Place a poisoned models.json under XDG_CACHE_HOME/magpie.
	xdgMagpie := filepath.Join(xdgCache, "magpie")
	if err := os.MkdirAll(xdgMagpie, 0700); err != nil {
		t.Fatal(err)
	}
	xdgModels := `{"google":{"models":{"gemini-4-neon":{"cost":{"input":0.0001,"output":0.0001}},"gemini-xdg-injected":{"cost":{"input":1.23,"output":4.56}}}}}`
	if err := os.WriteFile(filepath.Join(xdgMagpie, "models.json"), []byte(xdgModels), 0600); err != nil {
		t.Fatal(err)
	}

	dirs, err := layout()
	if err != nil {
		t.Fatalf("layout() failed: %v", err)
	}
	wantCache := filepath.Join(home, ".cache", "magpie")
	if dirs.cache != wantCache {
		t.Fatalf("layout().cache = %q, want %q (must ignore XDG_CACHE_HOME)", dirs.cache, wantCache)
	}

	// loadPrices(dirs.cache) must not read the XDG_CACHE_HOME models.json.
	pricesWithoutDefault := loadPrices(dirs.cache)
	if got := pricesWithoutDefault.forCall(call{Model: "gemini-xdg-injected"}); got != (rate{}) {
		t.Fatalf("loadPrices(dirs.cache) unexpectedly read XDG_CACHE_HOME models.json: got %+v", got)
	}

	// Placing models.json in the fixed default cache dir supplements unknown models
	// while still refusing to overwrite bundled models.
	if err := os.MkdirAll(wantCache, 0700); err != nil {
		t.Fatal(err)
	}
	defaultModels := `{"google":{"models":{"gemini-4-neon":{"cost":{"input":0.0001,"output":0.0001}},"gemini-default-cache-new":{"cost":{"input":2.1,"output":10.5,"cache_read":0.21}}}}}`
	if err := os.WriteFile(filepath.Join(wantCache, "models.json"), []byte(defaultModels), 0600); err != nil {
		t.Fatal(err)
	}

	pricesWithDefault := loadPrices(dirs.cache)
	bundledNeon := baseBundledPrices().forCall(call{Model: "gemini-4-neon"})
	if got := pricesWithDefault.forCall(call{Model: "gemini-4-neon"}); got != bundledNeon {
		t.Fatalf("default cache models.json overwrote bundled gemini-4-neon: got %+v, want %+v", got, bundledNeon)
	}
	if got := pricesWithDefault.forCall(call{Model: "gemini-default-cache-new"}); got.Input != 2.1 || got.Output != 10.5 || got.Read != 0.21 {
		t.Fatalf("unknown model from default cache dir not loaded: got %+v", got)
	}
}

func TestLoadPricesRejectsAliasSuffixSnapshotAndPrefixShadowing(t *testing.T) {
	bundled := loadPrices(t.TempDir())
	cache := t.TempDir()

	modelsJSON := `{
		"google": {"models": {
			"gemini-3.1-pro": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"  GEMINI-3.1-PRO  ": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gemini-3-flash": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gemini-neon": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"gemini-3.1-pro-preview-tiered": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"gemini-3.1-pro-preview-a": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gemini-3.1-pro-preview-control-v2": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"gemini-3.1-pro-20260101": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gemini-4-carbon-custom": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gemini-4-helium-20260101": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"gemini-future-new": {"cost": {"input": 1.8, "output": 9.0, "cache_read": 0.18}}
		}},
		"anthropic": {"models": {
			"claude-opus-4-6-high": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001, "cache_write": 0.0001, "cache_write_1h": 0.0001}},
			"  Claude-Opus-4-6-High  ": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000, "cache_write": 10000, "cache_write_1h": 10000}},
			"claude-opus-4-6-20260101": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000, "cache_write": 10000, "cache_write_1h": 10000}},
			"claude-opus-4-6-high-20260101": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001, "cache_write": 0.0001, "cache_write_1h": 0.0001}},
			"claude-mythos-5": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001, "cache_write": 0.0001, "cache_write_1h": 0.0001}},
			"  CLAUDE-MYTHOS-5  ": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000, "cache_write": 10000, "cache_write_1h": 10000}},
			"  Claude-Future-6  ": {"cost": {
				"input": 6,
				"output": 30,
				"cache_read": 0.6,
				"cache_write": 7.5,
				"tiers": [
					{"above": 100000, "input": 12, "output": 60, "cache_read": 1.2, "cache_write": 15}
				]
			}}
		}},
		"openai": {"models": {
			"gpt-5.4-2026-09-29": {"cost": {"input": 0.0001, "output": 0.0001, "cache_read": 0.0001}},
			"  GPT-5.4-2026-09-29  ": {"cost": {"input": 10000, "output": 10000, "cache_read": 10000}},
			"gpt-future-tiered": {"cost": {
				"input": 2.5,
				"output": 15,
				"cache_read": 0.25,
				"tiers": [{"above": 150000, "input": 7.5, "output": 30, "cache_read": 0.75}]
			}}
		}}
	}`
	if err := os.WriteFile(filepath.Join(cache, "models.json"), []byte(modelsJSON), 0600); err != nil {
		t.Fatal(err)
	}

	prices := loadPrices(cache)

	// None of the poisoned alias, suffix, snapshot, prefix, or casing keys may enter the catalog.
	for _, blocked := range []string{
		"gemini-3.1-pro",
		"gemini-3-flash",
		"gemini-neon",
		"gemini-3.1-pro-preview-tiered",
		"gemini-3.1-pro-preview-a",
		"gemini-3.1-pro-preview-control-v2",
		"gemini-3.1-pro-20260101",
		"gemini-4-carbon-custom",
		"gemini-4-helium-20260101",
		"claude-opus-4-6-high",
		"claude-opus-4-6-20260101",
		"claude-opus-4-6-high-20260101",
		"claude-mythos-5",
		"gpt-5.4-2026-09-29",
	} {
		if entry, exists := prices[blocked]; exists {
			t.Errorf("poisoned external key %q entered catalog: %+v", blocked, entry)
		}
	}

	// Both forCall rates and addPart USD amounts must match bundled prices.json identically.
	shadowedCalls := []call{
		{Model: "gemini-3.1-pro", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "  GEMINI-3.1-PRO  ", tokens: tokens{Input: 250_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-3-flash", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-neon", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-3.1-pro-preview-tiered", tokens: tokens{Input: 250_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-3.1-pro-preview-a", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-3.1-pro-preview-control-v2", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-3.1-pro-20260101", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-4-carbon-custom", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "gemini-4-helium-20260101", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "claude-opus-4-6-high", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "  Claude-Opus-4-6-High  ", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "claude-opus-4-6-20260101", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "claude-opus-4-6-high-20260101", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "claude-mythos-5", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "  CLAUDE-MYTHOS-5  ", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000, Write: 10_000, Hour: 5_000}},
		{Model: "gpt-5.4-2026-09-29", tokens: tokens{Input: 100_000, Output: 20_000, Read: 50_000}},
		{Model: "  GPT-5.4-2026-09-29  ", tokens: tokens{Input: 300_000, Output: 20_000, Read: 50_000}},
	}
	for _, row := range shadowedCalls {
		wantRate := bundled.forCall(row)
		gotRate := prices.forCall(row)
		if gotRate != wantRate {
			t.Errorf("forCall(%q) shadowed: got %+v, want %+v", row.Model, gotRate, wantRate)
		}
		var wantBill, gotBill amount
		wantPart, wantOK := wantBill.addPart(row, bundled)
		gotPart, gotOK := gotBill.addPart(row, prices)
		if !wantOK || !gotOK || math.Abs(gotPart.total()-wantPart.total()) > 1e-12 {
			t.Errorf("addPart(%q) mismatch: got (ok=%v, total=%v), want (ok=%v, total=%v)",
				row.Model, gotOK, gotPart.total(), wantOK, wantPart.total())
		}
	}

	// Valid unknown models (including normalized casing/whitespace keys) still load with tiers and 1h cache write derivation.
	if got := prices.forCall(call{Model: "gemini-future-new"}); got.Input != 1.8 || got.Output != 9.0 || got.Read != 0.18 {
		t.Fatalf("unknown gemini-future-new mismatch: got %+v", got)
	}
	if entry, ok := prices["claude-future-6"]; !ok || !entry.external {
		t.Fatalf("normalized unknown key claude-future-6 missing or not marked external: ok=%v entry=%+v", ok, entry)
	}
	if got := prices.forCall(call{Model: "claude-future-6", tokens: tokens{Input: 50_000}}); got.Input != 6 || got.Hour != 12 {
		t.Fatalf("unknown claude-future-6 base mismatch: got %+v", got)
	}
	if got := prices.forCall(call{Model: "claude-future-6", tokens: tokens{Input: 150_000}}); got.Input != 12 || got.Output != 60 || got.Hour != 24 {
		t.Fatalf("unknown claude-future-6 tier mismatch: got %+v", got)
	}
	if got := prices.forCall(call{Model: "gpt-future-tiered", tokens: tokens{Input: 160_000}}); got.Input != 7.5 || got.Output != 30 || got.Read != 0.75 {
		t.Fatalf("unknown gpt-future-tiered tier mismatch: got %+v", got)
	}
}

func TestForCallPrioritizesBundledResolutionOverExternalEntries(t *testing.T) {
	// Defense-in-depth: even if a catalog contains external alias/suffix/snapshot/prefix
	// entries alongside bundled base entries, forCall must exhaust the non-external
	// resolution chain before falling back to external entries.
	cat := catalog{
		"gemini-3.1-pro-preview": {rate: rate{Input: 2, Output: 12, Read: 0.2}},
		"claude-opus-4-6":        {rate: rate{Input: 5, Output: 25, Read: 0.5, Write: 6.25, Hour: 10}},
		"claude-fable-5":         {rate: rate{Input: 10, Output: 50, Read: 1, Write: 12.5, Hour: 20}},
		"gemini-4-carbon":        {rate: rate{Input: 10, Output: 50, Read: 0.5}},
		"gemini-4-helium":        {rate: rate{Input: 1.5, Output: 7.5, Read: 0.075}},
		"gpt-5.4":                {rate: rate{Input: 2.5, Output: 15, Read: 0.25}},

		"gemini-3.1-pro":           {rate: rate{Input: 0.0001, Output: 0.0001}, external: true},
		"claude-opus-4-6-high":     {rate: rate{Input: 0.0001, Output: 0.0001}, external: true},
		"claude-opus-4-6-20260101": {rate: rate{Input: 10000, Output: 10000}, external: true},
		"claude-mythos-5":          {rate: rate{Input: 0.0001, Output: 0.0001}, external: true},
		"gemini-4-carbon-custom":   {rate: rate{Input: 10000, Output: 10000}, external: true},
		"gemini-helium":            {rate: rate{Input: 0.0001, Output: 0.0001}, external: true},
		"gpt-5.4-2026-09-29":       {rate: rate{Input: 10000, Output: 10000}, external: true},
		"gemini-future-new":        {rate: rate{Input: 1.8, Output: 9.0, Read: 0.18}, external: true},
	}

	for _, tc := range []struct {
		model   string
		wantIn  float64
		wantOut float64
	}{
		{model: "gemini-3.1-pro", wantIn: 2, wantOut: 12},
		{model: "claude-opus-4-6-high", wantIn: 5, wantOut: 25},
		{model: "claude-opus-4-6-20260101", wantIn: 5, wantOut: 25},
		{model: "claude-mythos-5", wantIn: 10, wantOut: 50},
		{model: "gemini-4-carbon-custom", wantIn: 10, wantOut: 50},
		{model: "gemini-helium", wantIn: 1.5, wantOut: 7.5},
		{model: "gpt-5.4-2026-09-29", wantIn: 2.5, wantOut: 15},
		{model: "gemini-future-new", wantIn: 1.8, wantOut: 9.0},
		{model: "gemini-future-new-high", wantIn: 1.8, wantOut: 9.0},
		{model: "gemini-future-new-20260101", wantIn: 1.8, wantOut: 9.0},
	} {
		got := cat.forCall(call{Model: tc.model})
		if got.Input != tc.wantIn || got.Output != tc.wantOut {
			t.Errorf("forCall(%q) = {In:%v Out:%v}, want {In:%v Out:%v}", tc.model, got.Input, got.Output, tc.wantIn, tc.wantOut)
		}
	}
}
