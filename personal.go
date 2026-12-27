package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	personalFile       = "personal.dat"
	personalViewFile   = "personal-view.dat"
	personalViewSchema = 2
	personalBucketSpan = int64(5 * time.Minute / time.Millisecond)
	maxPersonalBuckets = 16384
	personalViewTTL    = int64(2 * time.Minute / time.Millisecond)
)

type personalBucket struct {
	At       int64   `json:"at"`
	Model    string  `json:"model"`
	Input    int64   `json:"input"`
	Output   int64   `json:"output"`
	Cache    int64   `json:"cache"`
	Requests int     `json:"requests"`
	USD      float64 `json:"usd"`
}

type personalWindow struct {
	Pool    string           `json:"pool"`
	Start   int64            `json:"start"`
	Reset   int64            `json:"reset"`
	Partial bool             `json:"partial"`
	Buckets []personalBucket `json:"buckets"`
}

type personalCache struct {
	Binding string
	Schema  int `json:"Schema,omitempty"`
	At      int64
	Samples []personalSample
}

type personalSample struct {
	personalWindow
	Read int64
	Used float64
}

func (member membership) localBinding(login string) string {
	data, _ := json.Marshal(member)
	return digest(string(data) + "\x00" + login)
}

type personalKey struct {
	at    int64
	model string
}

type personalBins map[personalKey]personalBucket

func (bins personalBins) add(row call, model string, from int64, usd float64) {
	stamp := row.At.UnixMilli()
	key := personalKey{max(from, stamp-stamp%personalBucketSpan), model}
	bucket := bins[key]
	bucket.At, bucket.Model = key.at, key.model
	bucket.Input += row.Input
	bucket.Output += row.Output
	bucket.Cache += max(int64(0), row.Read+row.Write)
	bucket.Requests++
	bucket.USD += usd
	bins[key] = bucket
}

func (bins personalBins) sample(line window) personalSample {
	buckets := slices.SortedFunc(maps.Values(bins), func(left, right personalBucket) int {
		if left.At != right.At {
			return cmp.Compare(left.At, right.At)
		}
		return cmp.Compare(left.Model, right.Model)
	})
	return personalSample{
		Read: line.Read, Used: line.Used,
		personalWindow: personalWindow{
			Pool: line.Pool, Start: line.Reset - week, Reset: line.Reset,
			Partial: line.Incomplete || line.Unpriced > 0 || len(buckets) == 0, Buckets: buckets,
		},
	}
}

func effectivePoolStart(pool memberPool, now int64) (int64, bool) {
	if pool.Reset <= 0 || pool.Reset <= now {
		return 0, false
	}
	start := pool.Start
	if start == 0 {
		start = pool.Reset - week
	}
	if start < pool.Reset-week || start > now || start >= pool.Reset {
		return 0, false
	}
	return start, true
}

func (sample personalSample) matchPool(report *familyReport, now, fresh int64) (int, bool) {
	index := -1
	for position, pool := range report.Pools {
		if pool.Name == sample.Pool {
			if index >= 0 || pool.Reset != sample.Reset {
				return -1, false
			}
			index = position
		}
	}
	if len(sample.Buckets) == 0 && max(now, report.Now)-sample.Read <= fresh {
		if index < 0 && len(report.Pools) < 32 {
			u := sample.Used
			report.Pools = append(report.Pools, memberPool{Name: sample.Pool, Read: sample.Read, Reset: sample.Reset, Used: &u})
		} else if index >= 0 && report.Pools[index].Read < sample.Read && report.Pools[index].Used != nil {
			u := sample.Used
			report.Pools[index].Read = sample.Read
			report.Pools[index].Used = &u
		}
	}
	return index, index >= 0
}

func (dirs paths) personal(member membership, login string, report *familyReport, now int64, interval int) []personalWindow {
	visible := []personalWindow{}
	if !report.UploadAllowed || member.Scope.Gateway || !member.Scope.CLI && !member.Scope.Desktop || !member.Permit.matches(login, now) {
		return visible
	}
	var self *memberRow
	for index := range report.Members {
		if row := &report.Members[index]; row.You {
			if self != nil || row.ViewOnly {
				return visible
			}
			self = row
		}
	}
	if self == nil {
		return visible
	}
	slotKey := loginSlotKey(login)
	expectedBinding := member.localBinding(login)
	saved, _, err := dirs.loadPersonalSlot(personalFile, slotKey, expectedBinding)
	if err != nil || saved.Binding != expectedBinding ||
		saved.At < member.Permit.From || saved.At > now {
		return visible
	}
	fresh := max((45 * time.Minute).Milliseconds(), int64(2*interval)*1000)
	for _, sample := range saved.Samples {
		series := sample.personalWindow
		if series.Reset <= max(now, report.Now) || series.Start < series.Reset-week || series.Start >= series.Reset ||
			series.Start > min(sample.Read, report.Now) || sample.Read < member.Permit.From || sample.Read > saved.At {
			continue
		}
		poolIdx, ok := sample.matchPool(report, now, fresh)
		if !ok || len(series.Buckets) == 0 {
			continue
		}
		poolStart, validStart := effectivePoolStart(report.Pools[poolIdx], now)
		if !validStart {
			continue
		}
		if poolStart > series.Start {
			filtered := make([]personalBucket, 0, len(series.Buckets))
			for _, b := range series.Buckets {
				if b.At >= poolStart && b.At < series.Reset {
					filtered = append(filtered, b)
				}
			}
			series.Start = poolStart
			series.Buckets = filtered
		}
		var matched *memberUse
		for index := range self.Usage {
			if usage := &self.Usage[index]; usage.Pool == series.Pool {
				if matched != nil {
					matched = nil
					break
				}
				matched = usage
			}
		}
		if matched != nil && matched.At == saved.At {
			series.Partial = series.Partial || matched.Retained || matched.Incomplete || max(now, report.Now)-saved.At > fresh
			visible = append(visible, series)
		}
	}
	return visible
}

func poolAcceptsModel(poolName string, explicit []string, allPools []localQuotaReading, model string) bool {
	model = familyID(model)
	if model == "" {
		return false
	}
	if len(explicit) > 0 {
		q := modelMatchQuality(explicit, model)
		if q == 0 {
			return false
		}
		for _, other := range allPools {
			if other.Pool != poolName && modelMatchQuality(other.Models, model) >= q {
				return false
			}
		}
		return true
	}
	switch poolName {
	case "Gemini":
		return strings.HasPrefix(model, "gemini-")
	case "Claude & GPT":
		return strings.HasPrefix(model, "claude-") || strings.HasPrefix(model, "gpt-")
	case "Claude":
		return strings.HasPrefix(model, "claude-")
	case "GPT":
		return strings.HasPrefix(model, "gpt-")
	}
	return false
}

// scanPersonalReadOnly builds a strictly local, read-only personal breakdown
// for view-only or externally-uploaded members (e.g., uploading via Magpie Plus)
// without ever uploading to /v1/usage. It enforces all membership, identity,
// permit, and pool-reset boundaries.
func (dirs paths) scanPersonalReadOnly(ctx context.Context, member membership, login string, report *familyReport, localPools []localQuotaReading, now int64) []personalWindow {
	visible := []personalWindow{}
	if report == nil || !member.Permit.matches(login, now) {
		return visible
	}
	// Require a unique self row in the authorized family report.
	var self *memberRow
	for index := range report.Members {
		if row := &report.Members[index]; row.You {
			if self != nil {
				return visible
			}
			self = row
		}
	}
	if self == nil {
		return visible
	}
	// Only run when in view-only mode (scope == {}) or when personal.dat is absent
	// for this slot (never bypass a corrupted personal.dat or failed write in upload mode).
	slotKey := loginSlotKey(login)
	binding := member.localBinding(login)
	if member.Scope != (scope{}) {
		if _, _, err := dirs.loadPersonalSlot(personalFile, slotKey, binding); !errors.Is(err, os.ErrNotExist) {
			return visible
		}
	}
	// Collect active reset windows from the family report.
	type activePool struct {
		name   string
		start  int64
		reset  int64
		models []string
	}
	var active []activePool
	var earliest int64
	for _, pool := range report.Pools {
		if pool.Reset <= max(now, report.Now) {
			continue
		}
		start, ok := effectivePoolStart(pool, now)
		if !ok {
			continue
		}
		var models []string
		for _, lp := range localPools {
			if lp.Pool == pool.Name && len(lp.Models) > 0 {
				models = lp.Models
				break
			}
		}
		active = append(active, activePool{name: pool.Name, start: start, reset: pool.Reset, models: models})
		if earliest == 0 || start < earliest {
			earliest = start
		}
	}
	if len(active) == 0 {
		return visible
	}
	var cached personalCache
	if unlock, lockErr := dirs.lockShared(ctx, personalViewLockFile, stateLockTimeout); lockErr == nil {
		var loadErr error
		cached, _, loadErr = dirs.withHeldLock(personalViewLockFile).loadPersonalSlot(personalViewFile, slotKey, binding)
		unlock()
		if loadErr == nil && cached.Binding == binding && cached.Schema == personalViewSchema &&
			cached.At >= member.Permit.From && now-cached.At >= 0 && now-cached.At <= personalViewTTL {
			matched := []personalWindow{}
			covered := true
			for _, ap := range active {
				found := false
				for _, sample := range cached.Samples {
					w := sample.personalWindow
					if w.Pool == ap.name && w.Reset == ap.reset && w.Start == ap.start {
						found = true
						if len(w.Buckets) > 0 {
							matched = append(matched, w)
						}
						break
					}
				}
				if !found {
					covered = false
					break
				}
			}
			if covered && len(matched) > 0 {
				return matched
			}
		}
	}
	since := earliest
	scanCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	calls, skips, rejectedIDs := dirs.evidenceWithConflicts(scanCtx, scope{CLI: true, Desktop: true}, login, dirs.loadAnchorsContext(scanCtx), time.UnixMilli(since), time.UnixMilli(now))
	if scanCtx.Err() != nil || dirs.guard(member, login, time.Now()) != nil {
		return visible
	}
	calls = dirs.mergeVerifiedCallsReadOnlyContext(scanCtx, login, calls, rejectedIDs, time.UnixMilli(since), time.UnixMilli(now))
	prices := loadPrices(dirs.cache)
	remaining := maxPersonalBuckets
	resultCache := personalCache{Binding: binding, Schema: personalViewSchema, At: now}
	for _, ap := range active {
		bins := personalBins{}
		var unpriced int
		for _, row := range calls {
			model := familyID(row.Model)
			if !poolAcceptsModel(ap.name, ap.models, localPools, model) {
				continue
			}
			at := row.At.UnixMilli()
			if at < ap.start || at > now || at >= ap.reset {
				continue
			}
			var tmp amount
			part, ok := tmp.addPart(row, prices)
			usd := 0.0
			if ok {
				usd = part.total()
			} else {
				unpriced++
			}
			if len(bins) <= remaining {
				bins.add(row, model, ap.start, usd)
			}
		}
		if len(bins) > remaining {
			bins = nil
		}
		remaining -= len(bins)
		buckets := slices.SortedFunc(maps.Values(bins), func(left, right personalBucket) int {
			if left.At != right.At {
				return cmp.Compare(left.At, right.At)
			}
			return cmp.Compare(left.Model, right.Model)
		})
		win := personalWindow{
			Pool:    ap.name,
			Start:   ap.start,
			Reset:   ap.reset,
			Partial: len(skips) > 0 || unpriced > 0,
			Buckets: buckets,
		}
		resultCache.Samples = append(resultCache.Samples, personalSample{personalWindow: win})
		if len(buckets) > 0 {
			visible = append(visible, win)
		}
	}
	if len(visible) > 0 {
		if unlock, lockErr := dirs.lockExclusive(ctx, personalViewLockFile, stateLockTimeout); lockErr == nil {
			pDirs := dirs.withHeldLock(personalViewLockFile)
			if pDirs.guard(member, login, time.Now()) == nil {
				_ = pDirs.savePersonalSlot(personalViewFile, slotKey, resultCache)
			}
			unlock()
		}
	}
	return visible
}
