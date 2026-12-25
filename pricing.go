package main

import (
	_ "embed"
	"encoding/json"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// snapshotDateSuffix matches trailing -YYYYMMDD or -YYYY-MM-DD snapshot suffixes
// used only as a pricing fallback when exact model keys miss.
var snapshotDateSuffix = regexp.MustCompile(`-(?:\d{8}|\d{4}-\d{2}-\d{2})$`)

//go:embed prices.json
var bundledPrices []byte

var maxModelsJSONBytes int64 = 64 << 20

const (
	minPositiveRatePerMillion float64 = 1e-4
	maxRatePerMillion         float64 = 10000
)

type rate struct {
	Input, Output float64
	Read          float64 `json:"cache_read"`
	Write         float64 `json:"cache_write"`
	Hour          float64 `json:"cache_write_1h"`
}

type price struct {
	rate
	Tiers           []json.RawMessage
	ContextOver200k json.RawMessage `json:"context_over_200k"`
}

func isClaudeModel(id string) bool {
	return strings.Contains(strings.ToLower(id), "claude")
}

type catalog map[string]price

type priceCacheEntry struct {
	path    string
	modTime time.Time
	size    int64
	prices  catalog
}

var (
	bundledCatalogOnce sync.Once
	bundledCatalog     catalog

	priceCacheMu sync.Mutex
	priceCache   priceCacheEntry
)

func baseBundledPrices() catalog {
	bundledCatalogOnce.Do(func() {
		bundledCatalog = catalog{}
		var flat map[string]price
		if json.Unmarshal(bundledPrices, &flat) == nil {
			for id, model := range flat {
				bundledCatalog[id] = model
			}
		}
	})
	return maps.Clone(bundledCatalog)
}

func validRateValue(v float64) bool {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxRatePerMillion {
		return false
	}
	if v > 0 && v < minPositiveRatePerMillion {
		return false
	}
	return true
}

func (r rate) valid() bool {
	return validRateValue(r.Input) &&
		validRateValue(r.Output) &&
		validRateValue(r.Read) &&
		validRateValue(r.Write) &&
		validRateValue(r.Hour) &&
		(r.Input > 0 || r.Output > 0)
}

func (p price) valid() bool {
	if !p.rate.valid() {
		return false
	}
	for _, raw := range p.Tiers {
		var tier struct {
			Above int64
			Tier  struct {
				Type string
				Size int64
			}
		}
		if json.Unmarshal(raw, &tier) != nil || tier.Above < 0 || tier.Tier.Size < 0 {
			return false
		}
		if tier.Tier.Type != "" && tier.Tier.Type != "context" {
			continue
		}
		candidate := p.rate
		candidate.Hour = 0
		if json.Unmarshal(raw, &candidate) != nil || !candidate.valid() {
			return false
		}
	}
	if len(p.ContextOver200k) > 0 && strings.TrimSpace(string(p.ContextOver200k)) != "null" {
		candidate := p.rate
		candidate.Hour = 0
		if json.Unmarshal(p.ContextOver200k, &candidate) != nil || !candidate.valid() {
			return false
		}
	}
	return true
}

func validMoney(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= maxUploadUSD
}

// loadPrices prefers the Magpie models cache and falls back to the bundled
// table so the plugin also works without Magpie installed.
func loadPrices(cache string) catalog {
	prices := baseBundledPrices()
	if strings.TrimSpace(cache) == "" {
		return prices
	}
	modelsPath := filepath.Join(cache, "models.json")
	info, err := os.Lstat(modelsPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxModelsJSONBytes {
		return prices
	}
	priceCacheMu.Lock()
	if priceCache.path == modelsPath && priceCache.size == info.Size() && priceCache.modTime.Equal(info.ModTime()) && priceCache.prices != nil {
		cached := maps.Clone(priceCache.prices)
		priceCacheMu.Unlock()
		return cached
	}
	priceCacheMu.Unlock()

	var vendors map[string]json.RawMessage
	if !readJSON(modelsPath, maxModelsJSONBytes, &vendors) {
		return prices
	}
	for vendor, prefix := range map[string]string{"google": "gemini-", "anthropic": "claude-", "openai": "gpt-"} {
		var provider struct {
			Models map[string]struct{ Cost price }
		}
		if json.Unmarshal(vendors[vendor], &provider) != nil {
			continue
		}
		for id, model := range provider.Models {
			if !strings.HasPrefix(id, prefix) {
				continue
			}
			// Never let an invalid, negative, extreme, or incomplete models.json
			// entry overwrite a valid bundled price.
			if !model.Cost.valid() {
				continue
			}
			if prev, exists := prices[id]; exists {
				if model.Cost.Read == 0 && prev.Read > 0 {
					model.Cost.Read = prev.Read
				}
				if model.Cost.Write == 0 && prev.Write > 0 {
					model.Cost.Write = prev.Write
				}
				if model.Cost.Hour <= 0 && prev.Hour > 0 && (!isClaudeModel(id) || model.Cost.Input == prev.Input) {
					model.Cost.Hour = prev.Hour
				}
				if len(model.Cost.Tiers) == 0 && len(prev.Tiers) > 0 {
					model.Cost.Tiers = prev.Tiers
				}
				if len(model.Cost.ContextOver200k) == 0 && len(prev.ContextOver200k) > 0 {
					model.Cost.ContextOver200k = prev.ContextOver200k
				}
			}
			prices[id] = model.Cost
		}
	}
	priceCacheMu.Lock()
	priceCache = priceCacheEntry{
		path:    modelsPath,
		modTime: info.ModTime(),
		size:    info.Size(),
		prices:  maps.Clone(prices),
	}
	priceCacheMu.Unlock()
	return prices
}

func (prices catalog) forCall(row call) rate {
	raw := normalize(row.Model)
	id := familyID(row.Model)
	base, ok := prices[raw]
	if !ok {
		base, ok = prices[id]
	}
	if !ok {
		if stripped := snapshotDateSuffix.ReplaceAllString(id, ""); stripped != id {
			base, ok = prices[stripped]
		}
	}
	if !ok && strings.HasPrefix(id, "gemini-4-carbon-") {
		base, ok = prices["gemini-4-carbon"]
	}
	if !ok && id == "gemini-4-helium" {
		base, ok = prices["gemini-helium"]
	}
	if !ok && id == "gemini-helium" {
		base, ok = prices["gemini-4-helium"]
	}
	if !ok && strings.HasPrefix(id, "claude-mythos-") {
		base, ok = prices["claude-fable-"+strings.TrimPrefix(id, "claude-mythos-")]
	}
	if !ok || !base.rate.valid() {
		return rate{}
	}
	selected := base.rate
	prompt := row.Input + row.Read + row.Write
	var highest int64
	hasValidTier := false
	for _, raw := range base.Tiers {
		var tier struct {
			Above int64
			Tier  struct {
				Type string
				Size int64
			}
		}
		if json.Unmarshal(raw, &tier) != nil || tier.Tier.Type != "" && tier.Tier.Type != "context" {
			continue
		}
		if tier.Tier.Size > 0 {
			tier.Above = tier.Tier.Size
		}
		if tier.Above <= 0 {
			continue
		}
		hasValidTier = true
		if tier.Above > highest && prompt > tier.Above {
			candidate := base.rate
			candidate.Hour = 0
			if json.Unmarshal(raw, &candidate) != nil || !candidate.valid() {
				return rate{}
			}
			highest = tier.Above
			selected = candidate
		}
	}
	if !hasValidTier && len(base.ContextOver200k) > 0 && strings.TrimSpace(string(base.ContextOver200k)) != "null" && prompt > 200_000 {
		override := base.rate
		override.Hour = 0
		if json.Unmarshal(base.ContextOver200k, &override) != nil || !override.valid() {
			return rate{}
		}
		selected = override
	}
	if id == "gemini-4-carbon" || strings.HasPrefix(id, "gemini-4-carbon-") {
		selected.Input = max(10, selected.Input)
		selected.Output = max(50, selected.Output)
		selected.Read = max(.5, selected.Read)
	} else if id == "gemini-4-argon" {
		selected.Input = max(4, selected.Input)
		selected.Output = max(20, selected.Output)
		selected.Read = max(.2, selected.Read)
	}
	if selected.Hour <= 0 {
		if (isClaudeModel(id) || isClaudeModel(row.Model)) && selected.Write > 0 && selected.Input > 0 {
			selected.Hour = 2 * selected.Input
		} else if selected.Hour == 0 {
			selected.Hour = selected.Write
		}
	}
	if !selected.valid() {
		return rate{}
	}
	return selected
}

func (bill *amount) addPart(row call, prices catalog) (amount, bool) {
	bill.Overlap = bill.Overlap || row.Overlap
	bill.Incomplete = bill.Incomplete || row.Overlap
	modelName := familyID(row.Model)
	if modelName == "" {
		modelName = normalize(row.Model)
	}
	recordUnpriced := func() (amount, bool) {
		bill.Unpriced++
		if modelName == "" {
			modelName = "unknown"
		}
		part := amount{
			InputTokens:  max(int64(0), row.Input),
			OutputTokens: max(int64(0), row.Output),
			CacheTokens:  max(int64(0), row.Read+row.Write),
			Unpriced:     1,
			Incomplete:   row.Overlap,
			Overlap:      row.Overlap,
		}
		bill.addModel(modelName, part)
		return part, false
	}
	cost := prices.forCall(row)
	if !cost.valid() ||
		row.Input > 0 && cost.Input <= 0 || row.Output > 0 && cost.Output <= 0 || row.Read > 0 && cost.Read <= 0 ||
		row.Write > row.Hour && cost.Write <= 0 || row.Hour > 0 && cost.Hour <= 0 {
		return recordUnpriced()
	}
	part := amount{
		Input:        float64(row.Input) * cost.Input / 1e6,
		Output:       float64(row.Output) * cost.Output / 1e6,
		Cache:        (float64(row.Read)*cost.Read + float64(row.Write-row.Hour)*cost.Write + float64(row.Hour)*cost.Hour) / 1e6,
		InputTokens:  max(int64(0), row.Input),
		OutputTokens: max(int64(0), row.Output),
		CacheTokens:  max(int64(0), row.Read+row.Write),
	}
	if !validMoney(part.Input) || !validMoney(part.Output) || !validMoney(part.Cache) || !validMoney(part.total()) ||
		!validMoney(bill.Input+part.Input) || !validMoney(bill.Output+part.Output) || !validMoney(bill.Cache+part.Cache) ||
		!validMoney(bill.total()+part.total()) {
		return recordUnpriced()
	}
	bill.Input += part.Input
	bill.Output += part.Output
	bill.Cache += part.Cache
	bill.InputTokens += part.InputTokens
	bill.OutputTokens += part.OutputTokens
	bill.CacheTokens += part.CacheTokens
	bill.addModel(modelName, part)
	return part, true
}

func (bill *amount) add(row call, prices catalog) float64 {
	part, ok := bill.addPart(row, prices)
	if !ok {
		return 0
	}
	return part.total()
}
