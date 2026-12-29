package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const basis = "agy-bound-week-usd-v3"

type reading struct {
	Pool           string
	Read, Reset    int64
	Used           float64
	Models         []string
	Recovered      bool
	ServerFallback bool
}

func (record reading) current(grant permit, now int64) bool {
	return record.Pool != "" && record.Read >= grant.From && record.Read <= now && record.Reset > now &&
		record.Reset-week <= record.Read && record.Used >= 0 && record.Used <= 100
}

func (record reading) expired(grant permit, now int64) bool {
	return record.Pool != "" && record.Read >= grant.From && record.Read <= now && record.Reset > 0 &&
		record.Reset <= now && record.Reset-week <= record.Read && record.Used >= 0 && record.Used <= 100
}

type fraction struct {
	Left  *float64 `json:"remainingFraction"`
	Alt   *float64 `json:"remaining_fraction"`
	Case  string
	Value *float64
}

type bucket struct {
	fraction
	Remaining            fraction
	Window, ID, BucketID string
	LegacyID             string          `json:"bucket_id"`
	Reset                json.RawMessage `json:"resetTime"`
	LegacyReset          json.RawMessage `json:"reset_time"`
	Disabled             bool
}

func (item bucket) left() (float64, bool) {
	for _, value := range []*float64{item.Left, item.Alt, item.Remaining.Left, item.Remaining.Alt} {
		if value != nil {
			return *value, *value >= 0 && *value <= 1
		}
	}
	if item.Remaining.Case == "remainingFraction" && item.Remaining.Value != nil {
		value := *item.Remaining.Value
		return value, value >= 0 && value <= 1
	}
	return 0, false
}

func (item bucket) deadline() int64 {
	raw := item.Reset
	if len(raw) == 0 {
		raw = item.LegacyReset
	}
	text := strings.Trim(string(raw), `"`)
	if stamp, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return stamp.UnixMilli()
	}
	num, err := strconv.ParseInt(text, 10, 64)
	if err != nil || num <= 0 {
		return 0
	}
	if num < 1e11 {
		num *= 1000
	}
	return num
}

var (
	modelName = regexp.MustCompile(`(?i)\b(?:` +
		`claude[ -]+(?:opus|sonnet|haiku|fable|mythos)[ -]+\d+(?:[.-]\d+)?(?:[ -]+(?:\d{8}|\d{4}-\d{2}-\d{2}))?` +
		`|claude[ -]+\d+(?:[.-]\d+)?[ -]+(?:opus|sonnet|haiku|fable|mythos)(?:[ -]+(?:\d{8}|\d{4}-\d{2}-\d{2}))?` +
		`|gpt[ -]+daybreak[ -]+(?:blue|red)(?:[ -]+latest)?(?:[ -]+(?:\d{8}|\d{4}-\d{2}-\d{2}))?` +
		`|gpt[ -]+(?:oss|image)[ -]+\d+(?:\.\d+)?b?(?:[ -]+(?:\d{8}|\d{4}-\d{2}-\d{2}))?` +
		`|gpt[ -]+(?:4o|\d+(?:\.\d+)?b?)(?:[ -]+(?:pro|mini|nano|codex|astra|sol|terra|luna|healthcare|ultra|preview|latest|image|oss|\d{8}|\d{4}-\d{2}-\d{2}))*` +
		`|gemini[ -]+\d+(?:\.\d+)?(?:[ -]+(?:neon|argon|carbon|helium|hydrogen|flash|lite|pro|ultra|image|live|tts|translate|preview|customtools|latest|\d{8}|\d{4}-\d{2}-\d{2}))*` +
		`|gemini[ -]+embedding[ -]+\d+(?:\.\d+)?` +
		`|gemini[ -]+(?:neon|argon|carbon|helium|hydrogen|(?:pro|flash(?:[ -]+lite)?)[ -]+latest)(?:[ -]+ultra)?` +
		`)\b`)
	modelSep = regexp.MustCompile(`[ -]+`)

	knownModelOnce  sync.Once
	knownModelRegex *regexp.Regexp
)

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func catalogKeyPattern(key string) string {
	parts := strings.Split(key, "-")
	var b strings.Builder
	for i, part := range parts {
		if i > 0 {
			if strings.HasPrefix(key, "claude-") && isDigits(parts[i-1]) && isDigits(part) && len(part) <= 2 {
				b.WriteString(`(?:[ -]+|\.)`)
			} else {
				b.WriteString(`[ -]+`)
			}
		}
		b.WriteString(regexp.QuoteMeta(part))
	}
	return b.String()
}

func knownModelMatcher() *regexp.Regexp {
	knownModelOnce.Do(func() {
		seen := map[string]struct{}{}
		for id := range baseBundledPrices() {
			if normalized := normalize(id); normalized != "" {
				seen[normalized] = struct{}{}
			}
		}
		for alias := range agyCanonicalAliases {
			if normalized := normalize(alias); normalized != "" {
				seen[normalized] = struct{}{}
			}
		}
		if len(seen) == 0 {
			return
		}
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			if d := cmp.Compare(len(b), len(a)); d != 0 {
				return d
			}
			return cmp.Compare(a, b)
		})
		patterns := make([]string, 0, len(keys))
		for _, k := range keys {
			patterns = append(patterns, catalogKeyPattern(k))
		}
		knownModelRegex = regexp.MustCompile(`(?i)\b(?:` + strings.Join(patterns, "|") + `)\b`)
	})
	return knownModelRegex
}

type textSpan struct {
	start, end int
}

func extractModelTokens(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	catalog := knownModelMatcher()
	var catSpans [][]int
	if catalog != nil {
		catSpans = catalog.FindAllStringIndex(text, -1)
	}
	fbSpans := modelName.FindAllStringIndex(text, -1)

	masked := []byte(text)
	var spans []textSpan

	for _, cs := range catSpans {
		superseded := false
		for _, fs := range fbSpans {
			if fs[0] <= cs[0] && fs[1] >= cs[1] && (fs[1]-fs[0]) > (cs[1]-cs[0]) {
				superseded = true
				break
			}
		}
		if superseded {
			continue
		}
		spans = append(spans, textSpan{start: cs[0], end: cs[1]})
		for i := cs[0]; i < cs[1]; i++ {
			masked[i] = ' '
		}
	}

	for _, fs := range modelName.FindAllIndex(masked, -1) {
		spans = append(spans, textSpan{start: fs[0], end: fs[1]})
	}

	slices.SortFunc(spans, func(a, b textSpan) int {
		return cmp.Compare(a.start, b.start)
	})

	tokens := make([]string, 0, len(spans))
	for _, sp := range spans {
		tokens = append(tokens, text[sp.start:sp.end])
	}
	return tokens
}

func extractPoolModels(description, fallback string) []string {
	rawModels := extractModelTokens(description)
	if len(rawModels) == 0 {
		rawModels = extractModelTokens(fallback)
	}
	var models []string
	for _, model := range rawModels {
		id := familyID(modelSep.ReplaceAllString(normalize(model), "-"))
		if id != "" && !slices.Contains(models, id) {
			models = append(models, id)
		}
	}
	descLower := normalize(description)
	for _, pair := range []struct{ label, target string }{
		{"orchestrator (neon)", "gemini-4-neon"},
		{"orchestrator (carbon)", "gemini-4-carbon"},
		{"orchestrator (argon)", "gemini-4-argon"},
		{"orchestrator (helium)", "gemini-4-helium"},
	} {
		if strings.Contains(descLower, pair.label) {
			if !slices.Contains(models, pair.target) {
				models = append(models, pair.target)
			}
			if !slices.Contains(models, "gemini-4-hydrogen") {
				models = append(models, "gemini-4-hydrogen")
			}
		}
	}
	return models
}

// usageEmailMatches validates optional email fields reported by `agy usage`.
// Real `agy usage --output-format json` omits email fields, so all-empty
// candidates are accepted while any present email must match login.
func usageEmailMatches(login string, emails ...string) bool {
	login = normalize(login)
	if login == "" {
		return false
	}
	for _, email := range emails {
		normalized := normalize(email)
		if normalized == "" {
			continue
		}
		if normalized != login {
			return false
		}
	}
	return true
}

type usageReport struct {
	Status, Email string
	Command       struct {
		Name string
		Data struct {
			Email  string
			Groups []struct {
				DisplayName, Name, Description string
				LegacyName                     string `json:"display_name"`
				Buckets                        []bucket
			}
		}
	}
}

func decodeUsageReport(raw []byte, login string) (usageReport, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return usageReport{}, quotaParseErr
	}
	var report usageReport
	if json.Unmarshal(raw, &report) != nil || report.Status != "SUCCESS" || report.Command.Name != "usage" {
		return usageReport{}, quotaParseErr
	}
	if !usageEmailMatches(login, report.Email, report.Command.Data.Email) {
		return usageReport{}, quotaEmailMismatch
	}
	return report, nil
}

func usageGroupPoolName(displayName, legacyName, name string) string {
	chosen := displayName
	if chosen == "" {
		chosen = legacyName
	}
	if chosen == "" {
		chosen = name
	}
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(chosen), " models"), " Models"), " and ", " & ")
}

func isWeeklyBucket(item bucket) bool {
	id := normalize(item.BucketID + item.LegacyID + item.ID)
	if id == "" || item.Disabled {
		return false
	}
	switch normalize(item.Window) {
	case "weekly", "week", "7d", "seven_days", "seven days":
		return true
	case "":
		return strings.HasSuffix(id, "weekly") || strings.HasSuffix(id, "7d")
	default:
		return false
	}
}

func cachedQuotaHasExpiredPool(raw []byte, login string, grant permit, readAt, now int64) bool {
	report, err := decodeUsageReport(raw, login)
	if err != nil {
		return false
	}
	activePools := map[string]bool{}
	expiredPools := map[string]bool{}
	for _, group := range report.Command.Data.Groups {
		pool := usageGroupPoolName(group.DisplayName, group.LegacyName, group.Name)
		for _, item := range group.Buckets {
			if !isWeeklyBucket(item) {
				continue
			}
			left, ok := item.left()
			if !ok {
				continue
			}
			record := reading{Pool: pool, Read: readAt, Reset: item.deadline(), Used: math.Round((1-left)*1e8) / 1e6}
			if record.current(grant, now) {
				activePools[pool] = true
			} else if record.expired(grant, now) {
				expiredPools[pool] = true
			}
		}
	}
	for pool := range expiredPools {
		if !activePools[pool] {
			return true
		}
	}
	return false
}

func parseUsage(raw []byte, login string, grant permit, now int64) []reading {
	readings, _ := parseUsageWithReason(raw, login, grant, now)
	return readings
}

func parseUsageWithReason(raw []byte, login string, grant permit, now int64) ([]reading, error) {
	readings, _, err := parseUsageDetailed(raw, login, grant, now)
	return readings, err
}

func parseUsageDetailed(raw []byte, login string, grant permit, now int64) ([]reading, bool, error) {
	report, err := decodeUsageReport(raw, login)
	if err != nil {
		return nil, false, err
	}
	var result []reading
	activePools := map[string]bool{}
	expiredPools := map[string]bool{}
	for _, group := range report.Command.Data.Groups {
		pool := usageGroupPoolName(group.DisplayName, group.LegacyName, group.Name)
		models := extractPoolModels(group.Description, pool)
		for _, item := range group.Buckets {
			if !isWeeklyBucket(item) {
				continue
			}
			left, ok := item.left()
			if !ok {
				continue
			}
			record := reading{Pool: pool, Read: now, Reset: item.deadline(), Models: models, Used: math.Round((1-left)*1e8) / 1e6}
			if record.current(grant, now) {
				result = append(result, record)
				activePools[pool] = true
			} else if record.expired(grant, now) {
				expiredPools[pool] = true
			}
		}
	}
	hasExpiredPool := false
	for pool := range expiredPools {
		if !activePools[pool] {
			hasExpiredPool = true
			break
		}
	}
	if len(result) == 0 {
		return nil, hasExpiredPool, quotaNoReset
	}
	return result, hasExpiredPool, nil
}

type localQuotaReading struct {
	Pool         string
	Read         int64
	Reset        int64
	Used         float64
	SessionUsed  *float64
	SessionReset int64
	Models       []string
}

// parseLocalUsage parses `agy usage --output-format json` for live local panel
// display, capturing both 7d weekly and 5h session quotas as well as
// untriggered (reset == 0) pools. Upload snapshots continue to use parseUsage.
func parseLocalUsage(raw []byte, login string, grant permit, now int64) []localQuotaReading {
	if len(raw) == 0 || now < grant.From {
		return nil
	}
	var report struct {
		Status, Email string
		Command       struct {
			Name string
			Data struct {
				Email  string
				Groups []struct {
					DisplayName, Name, Description string
					LegacyName                     string `json:"display_name"`
					Buckets                        []bucket
				}
			}
		}
	}
	if json.Unmarshal(raw, &report) != nil || report.Status != "SUCCESS" || report.Command.Name != "usage" {
		return nil
	}
	if !usageEmailMatches(login, report.Email, report.Command.Data.Email) {
		return nil
	}
	byPool := map[string]*localQuotaReading{}
	for _, group := range report.Command.Data.Groups {
		name := group.DisplayName
		if name == "" {
			name = group.LegacyName
		}
		if name == "" {
			name = group.Name
		}
		pool := poolID(strings.ReplaceAll(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(name), " models"), " Models"), " and ", " & "))
		if pool == "" {
			continue
		}
		models := extractPoolModels(group.Description, name)
		var hasWeekly bool
		var weeklyUsed float64
		var weeklyReset int64
		var sessUsed *float64
		var sessReset int64
		for _, item := range group.Buckets {
			id := normalize(item.BucketID + item.LegacyID + item.ID)
			if id == "" || item.Disabled {
				continue
			}
			left, ok := item.left()
			if !ok {
				continue
			}
			used := math.Round((1-left)*1e8) / 1e6
			win := normalize(item.Window)
			switch win {
			case "weekly", "week", "7d", "seven_days", "seven days":
				hasWeekly = true
				weeklyUsed = used
				weeklyReset = item.deadline()
			case "5h", "five_hours", "five hours", "session":
				v := used
				sessUsed = &v
				sessReset = item.deadline()
			case "":
				if strings.HasSuffix(id, "weekly") || strings.HasSuffix(id, "7d") {
					hasWeekly = true
					weeklyUsed = used
					weeklyReset = item.deadline()
				} else if strings.HasSuffix(id, "5h") || strings.HasSuffix(id, "session") {
					v := used
					sessUsed = &v
					sessReset = item.deadline()
				}
			}
		}
		if !hasWeekly {
			continue
		}
		if weeklyReset != 0 && (weeklyReset <= now || weeklyReset-week > now) {
			continue
		}
		entry := byPool[pool]
		if entry == nil {
			entry = &localQuotaReading{
				Pool:         pool,
				Read:         now,
				Reset:        weeklyReset,
				Used:         weeklyUsed,
				SessionUsed:  sessUsed,
				SessionReset: sessReset,
				Models:       models,
			}
			byPool[pool] = entry
		} else {
			if sessUsed != nil && entry.SessionUsed == nil {
				entry.SessionUsed = sessUsed
				entry.SessionReset = sessReset
			}
			for _, m := range models {
				if !slices.Contains(entry.Models, m) {
					entry.Models = append(entry.Models, m)
				}
			}
		}
	}
	var result []localQuotaReading
	for _, key := range slices.Sorted(maps.Keys(byPool)) {
		result = append(result, *byPool[key])
	}
	return result
}

func poolID(pool string) string {
	switch pool {
	case "Gemini", "Claude & GPT", "Claude", "GPT":
		return pool
	}
	return digest(normalize(pool))[:16]
}

func serverFallbackPools(report familyReport, grant permit, now int64) []reading {
	var result []reading
	seen := map[string]bool{}
	for _, pool := range report.Pools {
		id := poolID(pool.Name)
		if pool.Name == "" || seen[id] || pool.Reset <= now || pool.Reset-week > now {
			continue
		}
		if pool.Used == nil || math.IsNaN(*pool.Used) || math.IsInf(*pool.Used, 0) || *pool.Used < 0 || *pool.Used > 100 {
			continue
		}
		start := pool.Reset - week
		readAt := pool.Read
		if readAt <= 0 || readAt < start || readAt >= pool.Reset {
			continue
		}
		if readAt > now {
			if readAt-now > (5 * time.Minute).Milliseconds() {
				continue
			}
			readAt = now
		}
		if readAt < grant.From {
			if grant.From > now || grant.From < start || grant.From >= pool.Reset {
				continue
			}
			readAt = grant.From
		}
		rec := reading{
			Pool:           pool.Name,
			Read:           readAt,
			Reset:          pool.Reset,
			Used:           *pool.Used,
			ServerFallback: true,
		}
		if rec.current(grant, now) {
			seen[id] = true
			result = append(result, rec)
		}
	}
	if len(result) > 32 {
		return nil
	}
	slices.SortFunc(result, func(left, right reading) int {
		return cmp.Compare(left.Pool, right.Pool)
	})
	return result
}

// modelMatchQuality returns 2 on an exact match in explicit, 1 when model is a
// hyphen-delimited sub-variant of an explicit base family (e.g.
// "gemini-4-carbon-ultra" when `agy usage` lists "Gemini Carbon" -> "gemini-4-carbon"),
// and 0 otherwise.
func modelMatchQuality(explicit []string, model string) int {
	if model == "" || len(explicit) == 0 {
		return 0
	}
	if slices.Contains(explicit, model) {
		return 2
	}
	for _, candidate := range explicit {
		if candidate != "" && strings.HasPrefix(model, candidate+"-") {
			return 1
		}
	}
	return 0
}

func readingMatchQuality(pool reading, model string) int {
	model = familyID(model)
	if model == "" {
		return 0
	}
	if len(pool.Models) > 0 {
		return modelMatchQuality(pool.Models, model)
	}
	if !pool.ServerFallback {
		return 0
	}
	switch poolID(pool.Pool) {
	case "Gemini":
		if strings.HasPrefix(model, "gemini-") {
			return 1
		}
	case "Claude & GPT":
		if strings.HasPrefix(model, "claude-") || strings.HasPrefix(model, "gpt-") {
			return 1
		}
	case "Claude":
		if strings.HasPrefix(model, "claude-") {
			return 1
		}
	case "GPT":
		if strings.HasPrefix(model, "gpt-") {
			return 1
		}
	}
	return 0
}

func readingMatchesModel(pool reading, model string) bool {
	return readingMatchQuality(pool, model) > 0
}

func readingAcceptsModel(pool reading, pools []reading, model string) bool {
	q := readingMatchQuality(pool, model)
	if q == 0 {
		return false
	}
	return !slices.ContainsFunc(pools, func(other reading) bool {
		return other.Pool != pool.Pool && readingMatchQuality(other, model) >= q
	})
}

func anyReadingAcceptsModel(pools []reading, model string) bool {
	return slices.ContainsFunc(pools, func(pool reading) bool {
		return readingAcceptsModel(pool, pools, model)
	})
}

func choosePools(all []reading, grant permit, now int64) []reading {
	pools, _ := choosePoolsDetailed(all, grant, now)
	return pools
}

func choosePoolsDetailed(all []reading, grant permit, now int64) ([]reading, bool) {
	var latest int64
	for _, item := range all {
		if item.current(grant, now) {
			latest = max(latest, item.Read)
		}
	}
	pools := map[string]reading{}
	expiredPools := map[string]bool{}
	for _, item := range all {
		if !item.current(grant, now) {
			if item.expired(grant, now) {
				expiredPools[item.Pool] = true
			}
			continue
		}
		if item.Read != latest {
			continue
		}
		if before, exists := pools[item.Pool]; exists {
			if before.Reset != item.Reset || before.Used != item.Used {
				return nil, false
			}
			item.Models = append(slices.Clone(item.Models), before.Models...)
		}
		if len(item.Models) == 0 {
			for _, prior := range all {
				if prior.Pool == item.Pool && prior.Reset == item.Reset && len(prior.Models) > 0 && prior.current(grant, now) {
					item.Models = prior.Models
					break
				}
			}
		}
		pools[item.Pool] = item
	}
	if len(pools) > 32 {
		return nil, false
	}
	var result []reading
	for _, key := range slices.Sorted(maps.Keys(pools)) {
		result = append(result, pools[key])
	}
	hasExpiredPool := false
	for name := range expiredPools {
		if _, covered := pools[name]; !covered {
			hasExpiredPool = true
			break
		}
	}
	return result, hasExpiredPool
}

type bookWindow struct {
	Start, End int64
	amount
}

type bookFile struct {
	Binding string                  `json:"binding"`
	Pools   map[string][]bookWindow `json:"pools"`
}

const (
	maxCachedAmountUSD = 1e6
	maxCachedUnpriced  = 1e7
	maxCachedTokens    = 1 << 50
)

func validAmountFloat(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= maxCachedAmountUSD
}

func validAmount(bill amount) bool {
	if !validAmountFloat(bill.Input) || !validAmountFloat(bill.Output) || !validAmountFloat(bill.Cache) {
		return false
	}
	if !validAmountFloat(bill.total()) {
		return false
	}
	if bill.Unpriced < 0 || bill.Unpriced > maxCachedUnpriced {
		return false
	}
	if bill.InputTokens < 0 || bill.OutputTokens < 0 || bill.CacheTokens < 0 ||
		bill.InputTokens > maxCachedTokens || bill.OutputTokens > maxCachedTokens || bill.CacheTokens > maxCachedTokens ||
		bill.totalTokens() < 0 {
		return false
	}
	for _, item := range bill.Models {
		if item.Model == "" || len(item.Models) != 0 || !validAmount(item.amount) {
			return false
		}
	}
	return true
}

func validBookFile(book *bookFile) bool {
	if book == nil || book.Pools == nil || len(book.Pools) > 32 {
		return false
	}
	for pool, windows := range book.Pools {
		if pool == "" || len(windows) > 32 {
			return false
		}
		for _, entry := range windows {
			if entry.Start <= 0 || entry.End <= entry.Start || entry.End-entry.Start > week || !validAmount(entry.amount) {
				return false
			}
		}
	}
	return true
}

func (dirs paths) loadBook(member membership) *bookFile {
	slotKey := digest(member.Upload)
	if login := dirs.login(); login != "" && member.Permit.matchesIdentity(login) {
		slotKey = loginSlotKey(login)
	}
	return dirs.loadBookForSlot(member, slotKey)
}

func (dirs paths) loadBookForSlot(member membership, slotKey string) *bookFile {
	binding := digest(member.Upload)
	if slotKey == "" {
		slotKey = binding
	}
	store, legacy, migrated, err := dirs.loadHistoryStore()
	if err != nil {
		return &bookFile{Binding: binding, Pools: map[string][]bookWindow{}}
	}
	if book, ok := store.Slots[slotKey]; ok && book != nil && book.Binding == binding && validBookFile(book) {
		if migrated {
			store.Schema = multiSlotVersion
			_ = dirs.migrateLegacyStorage(historyFile, store)
		}
		return book
	}
	if slotKey != binding {
		if book, ok := store.Slots[binding]; ok && book != nil && book.Binding == binding && validBookFile(book) {
			store.Slots[slotKey] = book
			delete(store.Slots, binding)
			if migrated {
				store.Schema = multiSlotVersion
				_ = dirs.migrateLegacyStorage(historyFile, store)
			} else {
				_ = dirs.saveHistoryStore(store)
			}
			return book
		}
	}
	if legacy != nil && legacy.Binding == binding && validBookFile(legacy) {
		store.Slots[slotKey] = legacy
		if migrated {
			store.Schema = multiSlotVersion
			_ = dirs.migrateLegacyStorage(historyFile, store)
		} else {
			_ = dirs.saveHistoryStore(store)
		}
		return legacy
	}
	return &bookFile{Binding: binding, Pools: map[string][]bookWindow{}}
}

func (dirs paths) saveBook(book *bookFile) error {
	if book == nil {
		return invalidStorage
	}
	slotKey := book.Binding
	if login := dirs.login(); login != "" {
		if store, _, err := dirs.loadMemberships(); err == nil {
			if _, slot, ok := store.slotForLogin(login); ok && digest(slot.Member.Upload) == book.Binding {
				slotKey = loginSlotKey(login)
			}
		}
	}
	return dirs.saveBookForSlot(slotKey, book)
}

func (dirs paths) saveBookForSlot(slotKey string, book *bookFile) error {
	if book == nil || !validBookFile(book) {
		return invalidStorage
	}
	if err := dirs.guardWrite(historyFile); err != nil {
		return err
	}
	if slotKey == "" {
		slotKey = book.Binding
	}
	store, legacy, _, err := dirs.loadHistoryStore()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		store = historyStore{Schema: multiSlotVersion, Slots: map[string]*bookFile{}}
	}
	if store.Slots == nil {
		store.Slots = map[string]*bookFile{}
	}
	if legacy != nil && legacy.Binding != "" && legacy.Binding != book.Binding && validBookFile(legacy) {
		if _, exists := store.Slots[legacy.Binding]; !exists {
			store.Slots[legacy.Binding] = legacy
		}
	}
	store.Slots[slotKey] = book
	if slotKey != book.Binding {
		delete(store.Slots, book.Binding)
	}
	return dirs.saveHistoryStore(store)
}

func (book *bookFile) update(report snapshot) {
	if book.Pools == nil {
		book.Pools = map[string][]bookWindow{}
	}
	for _, line := range report.Windows {
		list := book.Pools[line.Pool]
		if line.Last != 0 || line.Overlap {
			list = rememberWindow(list, bookWindow{Start: line.Reset - week, End: line.Reset, amount: line.amount})
		}
		for _, prior := range line.Previous {
			list = slices.DeleteFunc(list, func(saved bookWindow) bool {
				return saved.Start == prior.Start && saved.End > prior.End
			})
			list = rememberWindow(list, bookWindow{Start: prior.Start, End: prior.End, amount: prior.amount})
		}
		slices.SortFunc(list, func(left, right bookWindow) int {
			if left.End != right.End {
				if left.End > right.End {
					return -1
				}
				return 1
			}
			return cmp.Compare(right.Start, left.Start)
		})
		if len(list) > 6 {
			list = list[:6]
		}
		book.Pools[line.Pool] = list
	}
}

func observedAmount(current, saved amount) amount {
	currentValid := validAmount(current)
	savedValid := validAmount(saved)
	if !savedValid {
		if currentValid {
			if current.Overlap {
				current.Incomplete = true
			}
			return current
		}
		return amount{}
	}
	if !currentValid {
		if saved.Overlap {
			saved.Incomplete = true
		}
		return saved
	}
	chosen := current
	other := saved
	if saved.total() > current.total() ||
		(saved.total() == current.total() && (saved.totalTokens() > current.totalTokens() ||
			(saved.totalTokens() == current.totalTokens() && saved.Unpriced > current.Unpriced))) {
		chosen = saved
		other = current
	}
	if current.Overlap || saved.Overlap {
		chosen.Overlap = true
		chosen.Incomplete = true
	}
	if other.totalTokens() > chosen.totalTokens() {
		candidate := chosen
		candidate.InputTokens = other.InputTokens
		candidate.OutputTokens = other.OutputTokens
		candidate.CacheTokens = other.CacheTokens
		if validAmount(candidate) && candidate.validForUpload() {
			chosen = candidate
		}
	}
	return chosen
}

func rememberWindow(list []bookWindow, entry bookWindow) []bookWindow {
	if !validAmount(entry.amount) {
		return list
	}
	for index, saved := range list {
		if saved.Start == entry.Start && saved.End == entry.End {
			list[index].amount = observedAmount(entry.amount, saved.amount)
			return list
		}
	}
	return append(list, entry)
}

func (dirs paths) collect(member membership, login string, pools []reading, calls map[string]call, book *bookFile, now time.Time) (snapshot, personalCache, error) {
	report := snapshot{Basis: basis, At: now.UnixMilli()}
	if !member.Permit.matches(login, report.At) {
		return report, personalCache{}, identityMissing
	}
	personal := personalCache{Binding: member.localBinding(login), At: report.At}
	remaining := maxPersonalBuckets
	prices := loadPrices(dirs.cache)
	var verified bool
	for _, pool := range pools {
		line := window{Pool: poolID(pool.Pool), Read: pool.Read, Reset: pool.Reset, Used: pool.Used, Codes: []string{member.Permit.Code}, Recovered: pool.Recovered}
		bins := personalBins{}
		byBucket := map[int64]usageBucket{}
		start := pool.Reset - week
		line.Incomplete = start < member.Permit.usageFrom()
		current := start
		var cached []amount
		for _, prior := range book.Pools[line.Pool] {
			if len(line.Previous) >= 4 {
				break
			}
			clippedEnd := min(prior.End, current)
			if prior.Start <= 0 || prior.Start < member.Permit.usageFrom() || prior.Start >= clippedEnd || clippedEnd-prior.Start > week {
				continue
			}
			savedAmount := prior.amount
			if clippedEnd < prior.End {
				savedAmount = amount{}
			}
			line.Previous = append(line.Previous, closed{Start: prior.Start, End: clippedEnd, amount: amount{}})
			cached = append(cached, savedAmount)
			current = prior.Start
		}
		for _, row := range calls {
			at := row.At.UnixMilli()
			if at < member.Permit.usageFrom() || at > report.At || at >= pool.Reset {
				continue
			}
			model := familyID(row.Model)
			if !readingAcceptsModel(pool, pools, model) {
				if anyReadingAcceptsModel(pools, model) {
					continue
				}
				if at >= start {
					line.Overlap = true
					line.Incomplete = true
					verified = true
				} else {
					for index, prior := range line.Previous {
						if prior.Start <= at && at < prior.End {
							line.Previous[index].Overlap = true
							line.Previous[index].Incomplete = true
							verified = true
						}
					}
				}
				continue
			}
			if at >= start {
				before := line.total()
				part, ok := line.addPart(row, prices)
				usd := 0.0
				if ok {
					usd = part.total()
				}
				sec := row.At.Unix()
				if sec > 0 {
					bAt := sec - (sec % bucketSeconds)
					b := byBucket[bAt]
					b.At = bAt
					if ok {
						b.Input += part.Input
						b.Output += part.Output
						b.Cache += part.Cache
					}
					b.InputTokens += part.InputTokens
					b.OutputTokens += part.OutputTokens
					b.CacheTokens += part.CacheTokens
					byBucket[bAt] = b
				}
				if len(bins) <= remaining {
					bins.add(row, model, max(start, member.Permit.usageFrom()), usd)
				}
				line.Last = max(line.Last, at)
				if at <= line.Read {
					line.AtRead += line.total() - before
				}
				verified = true
			} else {
				for index, prior := range line.Previous {
					if prior.Start <= at && at < prior.End {
						line.Previous[index].add(row, prices)
						verified = true
					}
				}
			}
		}
		if len(byBucket) > 0 && len(byBucket) <= maxBuckets {
			buckets := make([]usageBucket, 0, len(byBucket))
			for _, b := range byBucket {
				if b.total() > 0 || b.totalTokens() > 0 {
					buckets = append(buckets, b)
				}
			}
			slices.SortFunc(buckets, func(left, right usageBucket) int {
				return cmp.Compare(left.At, right.At)
			})
			line.Buckets = buckets
		}
		if len(bins) > remaining {
			bins = nil
		}
		remaining -= len(bins)
		personal.Samples = append(personal.Samples, bins.sample(line))
		for index := range line.Previous {
			prior := &line.Previous[index]
			prior.amount = observedAmount(prior.amount, cached[index])
			prior.Incomplete = prior.Start < member.Permit.usageFrom() || prior.Overlap
			verified = verified || prior.total() > 0 || prior.totalTokens() > 0 || prior.Unpriced > 0 || prior.Overlap
		}
		if line.Last != 0 || line.Overlap || slices.ContainsFunc(line.Previous, func(prior closed) bool {
			return prior.total() > 0 || prior.totalTokens() > 0 || prior.Unpriced > 0 || prior.Overlap
		}) {
			report.Windows = append(report.Windows, line)
		}
	}
	if !verified {
		return report, personal, noEvidence
	}
	return report, personal, nil
}
