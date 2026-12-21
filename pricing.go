package main

import (
	_ "embed"
	"encoding/json"
	"path/filepath"
	"strings"
)

//go:embed prices.json
var bundledPrices []byte

type rate struct {
	Input, Output float64
	Read          float64 `json:"cache_read"`
	Write         float64 `json:"cache_write"`
	Hour          float64 `json:"cache_write_1h"`
}

type price struct {
	rate
	Tiers []json.RawMessage
}

type catalog map[string]price

// loadPrices prefers the Magpie models cache and falls back to the bundled
// table so the plugin also works without Magpie installed.
func loadPrices(cache string) catalog {
	prices := catalog{
		"gemini-helium": {rate: rate{Input: 1.5, Output: 7.5, Read: 0.075}},
	}
	var flat map[string]price
	if json.Unmarshal(bundledPrices, &flat) == nil {
		for id, model := range flat {
			prices[id] = model
		}
	}
	var vendors map[string]json.RawMessage
	if readJSON(filepath.Join(cache, "models.json"), 128<<20, &vendors) {
		for vendor, prefix := range map[string]string{"google": "gemini-", "anthropic": "claude-", "openai": "gpt-"} {
			var provider struct {
				Models map[string]struct{ Cost price }
			}
			if json.Unmarshal(vendors[vendor], &provider) != nil {
				continue
			}
			for id, model := range provider.Models {
				if strings.HasPrefix(id, prefix) {
					prices[id] = model.Cost
				}
			}
		}
	}
	return prices
}

func (prices catalog) forCall(row call) rate {
	id := familyID(row.Model)
	base, ok := prices[row.Model]
	if !ok {
		base, ok = prices[id]
	}
	if !ok && id == "gemini-4-helium" {
		base, ok = prices["gemini-helium"]
	}
	if !ok {
		return rate{}
	}
	selected := base.rate
	var highest int64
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
		if tier.Above > highest && row.Input+row.Read+row.Write > tier.Above {
			highest = tier.Above
			selected = base.rate
			if json.Unmarshal(raw, &selected) != nil {
				return rate{}
			}
		}
	}
	if id == "gemini-4-carbon" || id == "gemini-4-argon" {
		selected.Input = max(4, selected.Input)
		selected.Output = max(20, selected.Output)
		selected.Read = max(.2, selected.Read)
	}
	if selected.Hour == 0 {
		selected.Hour = selected.Write
	}
	return selected
}

func (bill *amount) addPart(row call, prices catalog) (amount, bool) {
	bill.Overlap = bill.Overlap || row.Overlap
	bill.Incomplete = bill.Incomplete || row.Overlap
	cost := prices.forCall(row)
	if row.Input > 0 && cost.Input <= 0 || row.Output > 0 && cost.Output <= 0 || row.Read > 0 && cost.Read <= 0 ||
		row.Write > row.Hour && cost.Write <= 0 || row.Hour > 0 && cost.Hour <= 0 {
		bill.Unpriced++
		return amount{}, false
	}
	part := amount{
		Input:        float64(row.Input) * cost.Input / 1e6,
		Output:       float64(row.Output) * cost.Output / 1e6,
		Cache:        (float64(row.Read)*cost.Read + float64(row.Write-row.Hour)*cost.Write + float64(row.Hour)*cost.Hour) / 1e6,
		InputTokens:  max(int64(0), row.Input),
		OutputTokens: max(int64(0), row.Output),
		CacheTokens:  max(int64(0), row.Read+row.Write),
	}
	bill.Input += part.Input
	bill.Output += part.Output
	bill.Cache += part.Cache
	bill.InputTokens += part.InputTokens
	bill.OutputTokens += part.OutputTokens
	bill.CacheTokens += part.CacheTokens
	bill.addModel(familyID(row.Model), part)
	return part, true
}

func (bill *amount) add(row call, prices catalog) float64 {
	part, ok := bill.addPart(row, prices)
	if !ok {
		return 0
	}
	return part.total()
}
