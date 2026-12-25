package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

	// Explicit non-empty external tiers must take precedence over bundled tiers.
	explicitCache := t.TempDir()
	explicitJSON := `{
		"openai": {"models": {
			"gpt-5.4": {"cost": {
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
	gotExplicit := explicitPrices.forCall(call{Model: "gpt-5.4", tokens: tokens{Input: 160_000}})
	if gotExplicit.Input != 7.5 || gotExplicit.Output != 30 || gotExplicit.Read != 0.75 {
		t.Fatalf("external non-empty tiers did not override bundled tiers: got %+v", gotExplicit)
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

	// Overriding bundled claude-opus-5-6 input (4 -> 6) without cache_write_1h must NOT
	// inherit stale bundled prev.Hour (8); must derive 2 * 6 = 12.
	overriddenOpus := prices.forCall(call{Model: "claude-opus-5-6"})
	if overriddenOpus.Hour != 12 {
		t.Fatalf("overridden claude-opus-5-6 Hour = %v, want 12 (not stale 8)", overriddenOpus.Hour)
	}

	// Case-insensitive display/alias model lookup also derives 2 * Input.
	upperOpus := prices.forCall(call{Model: "Claude Opus 5.6 (High)"})
	if upperOpus.Hour != 12 {
		t.Fatalf("Claude Opus 5.6 (High) Hour = %v, want 12", upperOpus.Hour)
	}

	// Explicit non-zero cache_write_1h from models.json must take precedence over 2 * Input.
	explicitSonnet := prices.forCall(call{Model: "claude-sonnet-5-6"})
	if explicitSonnet.Hour != 9.9 {
		t.Fatalf("explicit cache_write_1h overridden: got %v, want 9.9", explicitSonnet.Hour)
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

	// Verify end-to-end USD calculation in addPart() with 1h cache write tokens.
	var bill amount
	part, ok := bill.addPart(call{
		Model: "claude-opus-5-6",
		tokens: tokens{
			Input:  100_000,
			Output: 10_000,
			Write:  1_000_000,
			Hour:   1_000_000,
		},
	}, prices)
	// Input: 0.1M * 6 = 0.6, Output: 0.01M * 30 = 0.3, Cache(1h): 1M * 12 = 12.0 -> total 12.9
	if !ok || math.Abs(part.Cache-12.0) > 1e-9 || math.Abs(part.total()-12.9) > 1e-9 {
		t.Fatalf("addPart 1h cache write mismatch: ok=%v part=%+v", ok, part)
	}
}
