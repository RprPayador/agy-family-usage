package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

const (
	week              = int64(7 * 24 * time.Hour / time.Millisecond)
	bucketSeconds     = 1800
	maxBuckets        = 400
	maxBillModels     = 128
	maxModelNameLen   = 200
	otherModelName    = "other"
	maxUploadUSD      = 1e8
	maxUploadTokens   = int64(1e14)
	maxUploadUnpriced = int(1e8)
)

var (
	denied             = errors.New("denied")
	integrityRejected  = errors.New("integrity")
	offline            = errors.New("offline")
	rejected           = errors.New("rejected")
	identityMissing    = errors.New("identity")
	invalidInvite      = errors.New("invite")
	invalidStorage     = errors.New("storage")
	noQuota            = errors.New("quota")
	quotaNoExe         = errors.New("quota:no_exe")
	quotaTimeout       = errors.New("quota:timeout")
	quotaExecErr       = errors.New("quota:exec_err")
	quotaParseErr      = errors.New("quota:parse_err")
	quotaEmailMismatch = errors.New("quota:email_mismatch")
	quotaNoReset       = errors.New("quota:no_reset")
	noEvidence         = errors.New("evidence")
	refreshFailed      = errors.New("refresh")
	readOnly           = errors.New("view-only")
	reportUnavailable  = errors.New("report-unavailable")
	hostName           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$`)
)

const reportMediaType = "application/vnd.magpie.family-report+json"
const hdrEstimateMeta = "X-Magpie-Family-Estimate-Meta"
const hdrEarlyReset = "X-Magpie-Family-Early-Reset"

type permit struct {
	Salt        string `json:"salt"`
	Code        string `json:"code"`
	From        int64  `json:"from"`
	Until       int64  `json:"until"`
	FullLedger  bool   `json:"fullLedger"`
	HistoryFrom int64  `json:"historyFrom,omitempty"`
}

type redemption struct {
	Permit permit `json:"permit"`
	Upload string `json:"upload"`
}

type scope struct {
	CLI     bool `json:"cli"`
	Desktop bool `json:"desktop"`
	Gateway bool `json:"gateway"`
}

type membership struct {
	redemption
	Server      string
	Cert        string
	Scope       scope
	SessionSalt string `json:"sessionSalt,omitempty"`
}

type amount struct {
	Input        float64       `json:"input"`
	Output       float64       `json:"output"`
	Cache        float64       `json:"cache"`
	InputTokens  int64         `json:"inputTokens,omitempty"`
	OutputTokens int64         `json:"outputTokens,omitempty"`
	CacheTokens  int64         `json:"cacheTokens,omitempty"`
	Unpriced     int           `json:"unpriced"`
	Incomplete   bool          `json:"incomplete"`
	Overlap      bool          `json:"overlap,omitempty"`
	Retained     bool          `json:"retained,omitempty"`
	Models       []modelAmount `json:"models,omitempty"`
}

type modelAmount struct {
	Model string `json:"model"`
	amount
}

func (bill amount) total() float64 { return bill.Input + bill.Output + bill.Cache }

func (bill amount) totalTokens() int64 {
	return bill.InputTokens + bill.OutputTokens + bill.CacheTokens
}

func (bill *amount) addModel(model string, part amount) {
	if model == "" || part.total() == 0 && part.totalTokens() == 0 && part.Unpriced == 0 {
		return
	}
	if len(model) > maxModelNameLen {
		model = model[:maxModelNameLen]
	}
	for index := range bill.Models {
		if bill.Models[index].Model == model {
			bill.Models[index].Input += part.Input
			bill.Models[index].Output += part.Output
			bill.Models[index].Cache += part.Cache
			bill.Models[index].InputTokens += part.InputTokens
			bill.Models[index].OutputTokens += part.OutputTokens
			bill.Models[index].CacheTokens += part.CacheTokens
			bill.Models[index].Unpriced += part.Unpriced
			bill.Models[index].Incomplete = bill.Models[index].Incomplete || part.Incomplete || part.Overlap
			bill.Models[index].Overlap = bill.Models[index].Overlap || part.Overlap
			bill.Models[index].Retained = bill.Models[index].Retained || part.Retained
			return
		}
	}
	part.Models = nil
	part.Incomplete = part.Incomplete || part.Overlap
	bill.Models = append(bill.Models, modelAmount{Model: model, amount: part})
	if len(bill.Models) > maxBillModels {
		bill.compactModels(maxBillModels)
	}
}

// compactModels deterministically caps bill.Models at limit (aligned with the
// server's 128-model Amount.valid() contract) by keeping the top limit-1 models
// by USD (then tokens, then unpriced count, then name) and folding the rest
// into the "other" bucket so total USD and total tokens stay exact.
func (bill *amount) compactModels(limit int) {
	if limit < 2 || len(bill.Models) <= limit {
		return
	}
	var other modelAmount
	other.Model = otherModelName
	hasOther := false
	named := make([]modelAmount, 0, len(bill.Models))
	for _, entry := range bill.Models {
		entry.Models = nil
		if entry.Model == otherModelName {
			other.Input += entry.Input
			other.Output += entry.Output
			other.Cache += entry.Cache
			other.InputTokens += entry.InputTokens
			other.OutputTokens += entry.OutputTokens
			other.CacheTokens += entry.CacheTokens
			other.Unpriced += entry.Unpriced
			other.Incomplete = other.Incomplete || entry.Incomplete || entry.Overlap
			other.Overlap = other.Overlap || entry.Overlap
			other.Retained = other.Retained || entry.Retained
			hasOther = true
			continue
		}
		named = append(named, entry)
	}
	slices.SortFunc(named, func(a, b modelAmount) int {
		if c := cmp.Compare(b.total(), a.total()); c != 0 {
			return c
		}
		if c := cmp.Compare(b.totalTokens(), a.totalTokens()); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Unpriced, a.Unpriced); c != 0 {
			return c
		}
		return cmp.Compare(a.Model, b.Model)
	})
	keep := limit - 1
	if len(named) <= keep {
		if hasOther {
			named = append(named, other)
		}
		bill.Models = named
		return
	}
	for _, extra := range named[keep:] {
		other.Input += extra.Input
		other.Output += extra.Output
		other.Cache += extra.Cache
		other.InputTokens += extra.InputTokens
		other.OutputTokens += extra.OutputTokens
		other.CacheTokens += extra.CacheTokens
		other.Unpriced += extra.Unpriced
		other.Incomplete = other.Incomplete || extra.Incomplete || extra.Overlap
		other.Overlap = other.Overlap || extra.Overlap
		other.Retained = other.Retained || extra.Retained
	}
	other.Incomplete = other.Incomplete || other.Overlap
	bill.Models = append(named[:keep:keep], other)
}

func (bill amount) validForUpload() bool {
	if !validMoney(bill.Input) || !validMoney(bill.Output) || !validMoney(bill.Cache) || !validMoney(bill.total()) {
		return false
	}
	if bill.Unpriced < 0 || bill.Unpriced > maxUploadUnpriced {
		return false
	}
	if bill.InputTokens < 0 || bill.OutputTokens < 0 || bill.CacheTokens < 0 || bill.totalTokens() > maxUploadTokens {
		return false
	}
	if !bill.Incomplete && bill.Overlap {
		return false
	}
	if len(bill.Models) > maxBillModels {
		return false
	}
	seen := make(map[string]bool, len(bill.Models))
	for _, entry := range bill.Models {
		if entry.Model == "" || len(entry.Model) > maxModelNameLen || seen[entry.Model] || len(entry.Models) > 0 || !entry.amount.validForUpload() {
			return false
		}
		seen[entry.Model] = true
	}
	return true
}

func sanitizeSnapshotForUpload(report snapshot) (snapshot, bool) {
	if len(report.Windows) > 0 {
		windows := make([]window, len(report.Windows))
		copy(windows, report.Windows)
		for i := range windows {
			w := &windows[i]
			if len(w.Models) > 0 {
				w.Models = slices.Clone(w.Models)
				w.compactModels(maxBillModels)
			}
			if !w.amount.validForUpload() || !validMoney(w.AtRead) || math.IsNaN(w.Used) || math.IsInf(w.Used, 0) {
				return snapshot{}, false
			}
			for _, b := range w.Buckets {
				if !validMoney(b.Input) || !validMoney(b.Output) || !validMoney(b.Cache) || !validMoney(b.total()) ||
					b.InputTokens < 0 || b.OutputTokens < 0 || b.CacheTokens < 0 || b.totalTokens() > maxUploadTokens {
					return snapshot{}, false
				}
			}
			if len(w.Previous) > 0 {
				w.Previous = slices.Clone(w.Previous)
				for j := range w.Previous {
					if len(w.Previous[j].Models) > 0 {
						w.Previous[j].Models = slices.Clone(w.Previous[j].Models)
						w.Previous[j].compactModels(maxBillModels)
					}
					if !w.Previous[j].amount.validForUpload() {
						return snapshot{}, false
					}
				}
			}
		}
		report.Windows = windows
	}
	return report, true
}

type closed struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	amount
}

type usageBucket struct {
	At           int64   `json:"at"`
	Input        float64 `json:"input,omitempty"`
	Output       float64 `json:"output,omitempty"`
	Cache        float64 `json:"cache,omitempty"`
	InputTokens  int64   `json:"inputTokens,omitempty"`
	OutputTokens int64   `json:"outputTokens,omitempty"`
	CacheTokens  int64   `json:"cacheTokens,omitempty"`
}

func (b usageBucket) total() float64 { return b.Input + b.Output + b.Cache }

func (b usageBucket) totalTokens() int64 { return b.InputTokens + b.OutputTokens + b.CacheTokens }

type window struct {
	Pool      string        `json:"pool"`
	Codes     []string      `json:"codes"`
	Read      int64         `json:"read"`
	Reset     int64         `json:"reset"`
	Used      float64       `json:"used"`
	Recovered bool          `json:"recovered,omitempty"`
	Last      int64         `json:"last"`
	AtRead    float64       `json:"atRead"`
	Previous  []closed      `json:"previous,omitempty"`
	Buckets   []usageBucket `json:"buckets,omitempty"`
	amount
}

type snapshot struct {
	Basis   string   `json:"basis"`
	At      int64    `json:"at"`
	Windows []window `json:"windows"`
}

type memberPoint struct {
	At              int64    `json:"at"`
	USD             float64  `json:"usd"`
	DeltaUSD        float64  `json:"deltaUsd,omitempty"`
	InputTokens     int64    `json:"inputTokens,omitempty"`
	OutputTokens    int64    `json:"outputTokens,omitempty"`
	CacheTokens     int64    `json:"cacheTokens,omitempty"`
	TotalTokens     int64    `json:"totalTokens,omitempty"`
	EstimatedTokens bool     `json:"estimatedTokens,omitempty"`
	PoolUsed        *float64 `json:"poolUsed,omitempty"`
	WindowPct       *float64 `json:"windowPct,omitempty"`
}

type quotaObservation struct {
	At   int64    `json:"at"`
	Used float64  `json:"used"`
	USD  *float64 `json:"usd"`
}

type memberLimit struct {
	Reset     int64   `json:"reset"`
	CapacityX float64 `json:"capacityX,omitempty"`
	Estimate  float64 `json:"estimate,omitempty"`
}

type memberPool struct {
	Name               string             `json:"name"`
	Start              int64              `json:"start,omitempty"`
	CycleStart         int64              `json:"cycleStart,omitempty"`
	Used               *float64           `json:"used,omitempty"`
	SessionUsed        *float64           `json:"sessionUsed,omitempty"`
	SessionReset       int64              `json:"sessionReset,omitempty"`
	Read               int64              `json:"read"`
	Reset              int64              `json:"reset"`
	CapacityX          float64            `json:"capacityX,omitempty"`
	Estimate           float64            `json:"estimate,omitempty"`
	EstimateBasis      string             `json:"estimateBasis,omitempty"`
	EstimateBias       string             `json:"estimateBias,omitempty"`
	EstimateNote       string             `json:"estimateNote,omitempty"`
	EarlyResetCount    int                `json:"earlyResetCount,omitempty"`
	EarlyResetAt       int64              `json:"earlyResetAt,omitempty"`
	EarlyResets        []int64            `json:"earlyResets,omitempty"`
	AtRead             float64            `json:"atRead,omitempty"`
	Reason             string             `json:"reason,omitempty"`
	Recovered          bool               `json:"recovered,omitempty"`
	QuotaSource        string             `json:"quotaSource,omitempty"`
	QuotaReadAt        int64              `json:"quotaReadAt,omitempty"`
	LastUsageAt        int64              `json:"lastUsageAt,omitempty"`
	QuotaBehindUsage   bool               `json:"quotaBehindUsage,omitempty"`
	QuotaLagSeconds    int64              `json:"quotaLagSeconds,omitempty"`
	Observations       []quotaObservation `json:"observations,omitempty"`
	CycleObservations  []quotaObservation `json:"cycleObservations,omitempty"`
	UsageTimeline      []memberPoint      `json:"usageTimeline,omitempty"`
	CycleUsageTimeline []memberPoint      `json:"cycleUsageTimeline,omitempty"`
	Audit              *quotaAudit        `json:"audit,omitempty"`
}

type quotaAudit struct {
	CapacityX  *float64        `json:"capacityX"`
	ObservedX  *float64        `json:"observedX"`
	ExplainedX *float64        `json:"explainedX"`
	UnknownX   *float64        `json:"unknownX"`
	Status     string          `json:"status"`
	Samples    int             `json:"samples"`
	Rates      []quotaRate     `json:"rates"`
	Members    []quotaMember   `json:"members"`
	Intervals  []quotaInterval `json:"intervals"`
	Signals    []quotaSignal   `json:"signals"`
}

type quotaRate struct {
	Model   string  `json:"model"`
	USDPerX float64 `json:"usdPerX"`
	Samples int     `json:"samples"`
}

type quotaMember struct {
	Name       string   `json:"name"`
	EstimatedX *float64 `json:"estimatedX"`
}

type quotaInterval struct {
	Start      int64    `json:"start"`
	End        int64    `json:"end"`
	ObservedX  *float64 `json:"observedX"`
	ExplainedX *float64 `json:"explainedX"`
	UnknownX   *float64 `json:"unknownX"`
	Status     string   `json:"status"`
	USD        *float64 `json:"usd"`
}

type quotaSignal struct {
	Kind   string `json:"kind"`
	Model  string `json:"model"`
	Member string `json:"member"`
	Detail string `json:"detail"`
}

type memberUse struct {
	Pool                    string        `json:"pool"`
	At                      int64         `json:"at"`
	TotalTokens             int64         `json:"totalTokens,omitempty"`
	EstimatedTokens         bool          `json:"estimatedTokens,omitempty"`
	WindowPct               *float64      `json:"windowPct,omitempty"`
	WindowPctBasis          string        `json:"windowPctBasis,omitempty"`
	SharePct                *float64      `json:"sharePct,omitempty"`
	TimelineSource          string        `json:"timelineSource,omitempty"`
	Timeline                []memberPoint `json:"timeline,omitempty"`
	QuotaLimitX             float64       `json:"quotaLimitX,omitempty"`
	QuotaLimitPct           float64       `json:"quotaLimitPct,omitempty"`
	QuotaLimitUsedPct       *float64      `json:"quotaLimitUsedPct,omitempty"`
	OverQuotaLimit          bool          `json:"overQuotaLimit,omitempty"`
	DeviceCount             int           `json:"deviceCount,omitempty"`
	PreReset                *amount       `json:"preReset,omitempty"`
	PreResetTokens          int64         `json:"preResetTokens,omitempty"`
	PreResetEstimatedTokens bool          `json:"preResetEstimatedTokens,omitempty"`
	CycleTimeline           []memberPoint `json:"cycleTimeline,omitempty"`
	amount
}

type memberRow struct {
	Name                string      `json:"name"`
	You                 bool        `json:"you,omitempty"`
	ViewOnly            bool        `json:"viewOnly,omitempty"`
	QuotaLimitX         float64     `json:"quotaLimitX,omitempty"`
	QuotaLimitPct       float64     `json:"quotaLimitPct,omitempty"`
	DeviceCount         int         `json:"deviceCount,omitempty"`
	EffectiveUsageSince int64       `json:"effectiveUsageSince,omitempty"`
	Usage               []memberUse `json:"usage"`
}

type familyReport struct {
	Group         string `json:"group"`
	Now           int64  `json:"now"`
	UploadAllowed bool   `json:"uploadAllowed"`
	// AutoUpgrade is currently emitted only by the admin Report in magpie-plus
	// and omitted from /v1/check (memberReport). When nil, the panel falls back
	// to local.serverAutoUpgrade from /v1/policy; surfacing policy changes
	// immediately on panel refresh requires a companion change in magpie-plus.
	AutoUpgrade *bool                  `json:"autoUpgrade,omitempty"`
	Pools       []memberPool           `json:"pools"`
	Members     []memberRow            `json:"members"`
	Limits      map[string]memberLimit `json:"limits,omitempty"`
}

type clientPolicy struct {
	IntervalSeconds    int                   `json:"intervalSeconds"`
	UploadAllowed      bool                  `json:"uploadAllowed"`
	AutoUpgrade        *bool                 `json:"autoUpgrade,omitempty"`
	ManualTarget       bool                  `json:"manualTarget,omitempty"`
	TargetVersion      string                `json:"targetVersion,omitempty"`
	Update             *familyupdate.Release `json:"update,omitempty"`
	Challenge          string                `json:"challenge,omitempty"`
	ChallengeExpiresAt int64                 `json:"challengeExpiresAt,omitempty"`
	ChallengeKeySalt   string                `json:"challengeKeySalt,omitempty"`
}

func (policy clientPolicy) autoUpgradeAllowed() bool {
	return policy.AutoUpgrade == nil || *policy.AutoUpgrade
}

type clientHello struct {
	Client         string   `json:"client"`
	Version        string   `json:"version"`
	State          string   `json:"state,omitempty"`
	BinaryHash     string   `json:"binaryHash,omitempty"`
	ManifestOK     *bool    `json:"manifestOk,omitempty"`
	ManifestIssues []string `json:"manifestIssues,omitempty"`
	Audit          []string `json:"audit,omitempty"`
}

func digest(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func isHex(value string, size int) bool {
	_, err := hex.DecodeString(value)
	return len(value) == size && err == nil
}

func normalize(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func loginSlotKey(login string) string {
	n := normalize(login)
	if n == "" {
		return ""
	}
	return digest(n)
}

func proof(key, email string) string {
	email = normalize(email)
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || strings.ContainsAny(email, " \r\n") {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("family-agy\x00" + email))
	return hex.EncodeToString(mac.Sum(nil))
}

func (grant permit) matchesIdentity(email string) bool {
	tag := proof(grant.Salt, email)
	return len(tag) == 64 && isHex(grant.Salt, 64) && hmac.Equal([]byte(grant.Code), []byte(tag[:16]))
}

func (grant permit) matches(email string, now int64) bool {
	return grant.matchesIdentity(email) &&
		grant.From > 0 && grant.From <= now && now < grant.Until && grant.Until-grant.From <= 30*week/7 &&
		(grant.HistoryFrom == 0 || grant.HistoryFrom >= grant.From-week && grant.HistoryFrom < grant.From)
}

func (grant permit) usageFrom() int64 {
	if grant.HistoryFrom > 0 {
		return grant.HistoryFrom
	}
	return grant.From
}

func strict(data []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

// decodeResponse decodes server HTTP JSON responses forward-compatibly by
// ignoring unknown future fields while still enforcing a single JSON value.
func decodeResponse(data []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

const (
	checkAttemptTimeout = 8 * time.Second
	checkRetryDelay     = 200 * time.Millisecond
)

type transportPair struct {
	proxy     *http.Transport
	direct    *http.Transport
	notBefore time.Time
	notAfter  time.Time
	hasCert   bool
}

var (
	transportMu   sync.Mutex
	transportPool = map[string]*transportPair{}
)

func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if val := strings.TrimSpace(os.Getenv(key)); val != "" {
			return val
		}
	}
	return ""
}

func matchesNoProxy(host, port, noProxy string) bool {
	if strings.TrimSpace(noProxy) == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(host)
	for _, raw := range strings.Split(noProxy, ",") {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if strings.Contains(entry, "/") {
			if ip != nil {
				if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
					return true
				}
			}
			continue
		}
		entryHost, entryPort := entry, ""
		if h, p, err := net.SplitHostPort(entry); err == nil {
			entryHost, entryPort = h, p
		}
		if entryPort != "" && entryPort != port {
			continue
		}
		entryHost = strings.TrimSuffix(entryHost, ".")
		if entryHost == "" {
			continue
		}
		if strings.HasPrefix(entryHost, ".") {
			if host == entryHost[1:] || strings.HasSuffix(host, entryHost) {
				return true
			}
			continue
		}
		if host == entryHost || (ip == nil && strings.HasSuffix(host, "."+entryHost)) {
			return true
		}
	}
	return false
}

// envProxyURL resolves HTTP_PROXY/HTTPS_PROXY/NO_PROXY dynamically per request
// (matching http.ProxyFromEnvironment semantics while reacting to runtime/test env changes).
func envProxyURL(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	host := strings.ToLower(req.URL.Hostname())
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil, nil
	}
	if matchesNoProxy(host, req.URL.Port(), firstNonEmptyEnv("NO_PROXY", "no_proxy")) {
		return nil, nil
	}
	var raw string
	if strings.EqualFold(req.URL.Scheme, "https") {
		raw = firstNonEmptyEnv("HTTPS_PROXY", "https_proxy")
	} else {
		raw = firstNonEmptyEnv("HTTP_PROXY", "http_proxy")
	}
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, nil
	}
	return parsed, nil
}

var proxyResolver = envProxyURL

func newPooledTransport(tlsCfg *tls.Config, proxyFn func(*http.Request) (*url.URL, error), dialTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 proxyFn,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   dialTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func (member membership) transportPair() (*transportPair, error) {
	base, err := url.Parse(member.Server)
	if err != nil || !hostName.MatchString(base.Hostname()) || base.User != nil ||
		base.Scheme+"://"+base.Host != member.Server || strings.HasSuffix(base.Host, ":") ||
		(base.Scheme != "https" && !(base.Scheme == "http" && base.Hostname() == "127.0.0.1" && base.Port() != "")) {
		return nil, invalidInvite
	}
	if base.Port() != "" {
		if port, err := strconv.Atoi(base.Port()); err != nil || port < 1 || port > 65535 {
			return nil, invalidInvite
		}
	}
	now := time.Now()
	key := member.Server + "\x00" + member.Cert
	transportMu.Lock()
	if cached, ok := transportPool[key]; ok {
		if !cached.hasCert || (!now.Before(cached.notBefore) && !now.After(cached.notAfter)) {
			transportMu.Unlock()
			return cached, nil
		}
		cached.proxy.CloseIdleConnections()
		cached.direct.CloseIdleConnections()
		delete(transportPool, key)
	}
	transportMu.Unlock()

	config := &tls.Config{MinVersion: tls.VersionTLS12}
	var notBefore, notAfter time.Time
	hasCert := false
	if member.Cert != "" {
		raw, err := base64.RawURLEncoding.DecodeString(member.Cert)
		if err != nil || len(member.Cert) > 1400 || base.Scheme != "https" {
			return nil, invalidInvite
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil || leaf.IsCA || leaf.VerifyHostname(base.Hostname()) != nil ||
			now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return nil, invalidInvite
		}
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AddCert(leaf)
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !leaf.Equal(state.PeerCertificates[0]) {
				return invalidInvite
			}
			return nil
		}
		notBefore, notAfter, hasCert = leaf.NotBefore, leaf.NotAfter, true
	}
	pair := &transportPair{
		proxy:     newPooledTransport(config.Clone(), func(req *http.Request) (*url.URL, error) { return proxyResolver(req) }, 4*time.Second),
		direct:    newPooledTransport(config.Clone(), nil, 5*time.Second),
		notBefore: notBefore,
		notAfter:  notAfter,
		hasCert:   hasCert,
	}
	transportMu.Lock()
	if len(transportPool) >= 16 {
		for k, old := range transportPool {
			old.proxy.CloseIdleConnections()
			old.direct.CloseIdleConnections()
			delete(transportPool, k)
		}
	}
	transportPool[key] = pair
	transportMu.Unlock()
	return pair, nil
}

func (member membership) transport() (*http.Transport, error) {
	pair, err := member.transportPair()
	if err != nil {
		return nil, err
	}
	return pair.proxy, nil
}

func (member membership) post(ctx context.Context, path, token string, report *snapshot, result any) error {
	return member.request(ctx, path, token, report, result, false, false)
}

func (member membership) request(ctx context.Context, path, token string, report *snapshot, result any, history, view bool) error {
	var data []byte
	var err error
	if report != nil {
		sanitized, ok := sanitizeSnapshotForUpload(*report)
		if !ok {
			return rejected
		}
		data, err = json.Marshal(&sanitized)
		if err != nil || len(data) > 256<<10 {
			return rejected
		}
	}
	headers := map[string]string{}
	if path == "/v1/usage" || path == "/v1/check" {
		headers[hdrEstimateMeta] = "1"
		headers[hdrEarlyReset] = "1"
	}
	if history {
		headers["X-Magpie-Family-History"] = "allow"
	}
	if view {
		headers["Accept"] = reportMediaType
		headers["X-Magpie-Family-Metrics"] = "1"
		headers[hdrEarlyReset] = "1"
	}
	if report != nil {
		headers["Content-Type"] = "application/json"
	}
	response, err := member.raw(ctx, http.MethodPost, path, token, data, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if result == nil && response.StatusCode == http.StatusNoContent {
		return nil
	}
	if result != nil && response.StatusCode == http.StatusOK {
		limit := int64(4096)
		if view {
			if response.Header.Get("Content-Type") != reportMediaType {
				return reportUnavailable
			}
			limit = 1 << 20
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
		if err == nil && int64(len(body)) <= limit && decodeResponse(body, result) {
			return nil
		}
	}
	if response.StatusCode == http.StatusBadRequest {
		return rejected
	}
	return offline
}

func isAttestedPath(path string) bool {
	return path == "/v1/policy" || path == "/v1/check" || path == "/v1/usage"
}

func (member membership) sessionCacheKey() string {
	if member.Server == "" || member.Upload == "" {
		return ""
	}
	return digest(member.Server + "\x00" + member.Upload + "\x00" + member.Permit.Salt + "\x00" + member.Permit.Code)
}

var (
	sessionSaltPersistMu sync.Mutex
	sessionSaltLayout    = layout
)

func (member membership) sameAuthorization(other membership) bool {
	member.SessionSalt = ""
	other.SessionSalt = ""
	return member == other
}

func (member membership) persistSessionSalt(newSalt string) {
	newSalt = strings.TrimSpace(newSalt)
	if newSalt == "" {
		return
	}
	sessionSaltPersistMu.Lock()
	defer sessionSaltPersistMu.Unlock()
	dirs, err := sessionSaltLayout()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	unlock, err := dirs.lockExclusive(ctx, membershipLockFile, stateLockTimeout)
	if err != nil {
		return
	}
	defer unlock()
	dirs = dirs.withHeldLock(membershipLockFile)
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) == 0 {
		return
	}
	for key, slot := range store.Slots {
		if !slot.Member.sameAuthorization(member) {
			continue
		}
		if strings.TrimSpace(slot.Member.SessionSalt) == newSalt {
			return
		}
		slot.Member.SessionSalt = newSalt
		store.Slots[key] = slot
		_ = dirs.saveMemberships(store)
		return
	}
}

func (member membership) effectiveSessionSalt(nonce, cachedSalt string, saltBound bool) string {
	if strings.TrimSpace(nonce) == "" {
		return ""
	}
	if saltBound {
		return strings.TrimSpace(cachedSalt)
	}
	return ""
}

func isChallengeRetryResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusForbidden {
		return false
	}
	integrityHdr := strings.ToLower(strings.TrimSpace(resp.Header.Get(hdrIntegrityResult)))
	return integrityHdr == integrityChallengeExpired || integrityHdr == integrityChallengeRequired
}

func (member membership) captureChallengeFromResponse(h http.Header, resetSalt bool) (nonce string, sessionSalt string) {
	nonce, expiresAt, sessionSalt := parseChallengeHeaders(h)
	if key := member.sessionCacheKey(); key != "" && (nonce != "" || sessionSalt != "") {
		storeChallengeWithOptions(key, nonce, expiresAt, sessionSalt, attestNow(), resetSalt)
	}
	if sessionSalt != "" {
		member.persistSessionSalt(sessionSalt)
	}
	return nonce, sessionSalt
}

func (member membership) raw(ctx context.Context, method, path, token string, data []byte, headers map[string]string) (*http.Response, error) {
	return member.rawWithIntegrity(ctx, method, path, token, data, headers, nil, true)
}

func (member membership) rawWithIntegrity(ctx context.Context, method, path, token string, data []byte, headers map[string]string, repOverride *integrityReport, allowRetry bool) (*http.Response, error) {
	pair, err := member.transportPair()
	if err != nil || !isHex(token, 64) {
		return nil, invalidInvite
	}
	timeout := 12 * time.Second
	if path == "/v1/update" {
		timeout = time.Minute
	}
	var integrityHdrs map[string]string
	if isAttestedPath(path) {
		var rep integrityReport
		if repOverride != nil {
			rep = *repOverride
		} else if dirs, err := layout(); err == nil {
			rep = currentIntegrity(dirs)
		} else {
			rep = currentIntegrity(paths{})
		}
		now := attestNow()
		nonce, cachedSalt, saltBound := takeChallengeState(member.sessionCacheKey(), now)
		sessionSalt := member.effectiveSessionSalt(nonce, cachedSalt, saltBound)
		integrityHdrs = rep.attestHeaders(method, path, data, token, member.Permit, nonce, sessionSalt, now)
	}
	buildReq := func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, member.Server+path, bytes.NewReader(data))
		if err != nil {
			return nil, invalidInvite
		}
		req.Header.Set("Authorization", "Bearer "+token)
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		if path == "/v1/check" || path == "/v1/usage" {
			if req.Header.Get(hdrEstimateMeta) == "" {
				req.Header.Set(hdrEstimateMeta, "1")
			}
		}
		if path == "/v1/policy" {
			if req.Header.Get(hdrManualTarget) == "" {
				req.Header.Set(hdrManualTarget, "1")
			}
		}
		for name, value := range integrityHdrs {
			if req.Header.Get(name) == "" {
				req.Header.Set(name, value)
			}
		}
		return req, nil
	}
	request, err := buildReq()
	if err != nil {
		return nil, err
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	proxyURL, _ := proxyResolver(request)
	var response *http.Response
	if proxyURL != nil {
		proxyClient := http.Client{Transport: pair.proxy, Timeout: timeout, CheckRedirect: noRedirect}
		response, err = proxyClient.Do(request)
		if err != nil && ctx.Err() == nil {
			// Smart fallback to direct dial (with identical pinned TLS config) if the
			// configured proxy is unreachable or drops the connection.
			if directReq, reqErr := buildReq(); reqErr == nil {
				directClient := http.Client{Transport: pair.direct, Timeout: timeout, CheckRedirect: noRedirect}
				response, err = directClient.Do(directReq)
			}
		}
	} else {
		directClient := http.Client{Transport: pair.direct, Timeout: timeout, CheckRedirect: noRedirect}
		response, err = directClient.Do(request)
	}
	if err != nil {
		return nil, offline
	}
	retryChallenge := isChallengeRetryResponse(response)
	respNonce, _ := member.captureChallengeFromResponse(response.Header, retryChallenge)
	if retryChallenge {
		response.Body.Close()
		if !allowRetry || !isAttestedPath(path) {
			return nil, integrityRejected
		}
		if respNonce == "" && path != "/v1/policy" {
			if _, refreshErr := member.policyOnce(ctx, clientKind, version, "", nil, false); refreshErr != nil {
				return nil, refreshErr
			}
		} else if respNonce == "" && path == "/v1/policy" {
			return nil, integrityRejected
		}
		return member.rawWithIntegrity(ctx, method, path, token, data, headers, repOverride, false)
	}
	if response.StatusCode == 403 && response.Header.Get(hdrIntegrityResult) == "rejected" {
		response.Body.Close()
		return nil, integrityRejected
	}
	if response.StatusCode == 403 && response.Header.Get("X-Magpie-Family-Mode") == "view-only" {
		response.Body.Close()
		return nil, readOnly
	}
	if response.StatusCode == 401 || response.StatusCode == 403 {
		response.Body.Close()
		return nil, denied
	}
	return response, nil
}

const (
	hdrManualUpgrade = "X-Magpie-Manual-Upgrade"
	hdrManualTarget  = "X-Magpie-Manual-Target"
)

func (member membership) policy(ctx context.Context, client, version, state string) (clientPolicy, error) {
	return member.policyOnce(ctx, client, version, state, nil, true)
}

func (member membership) policyWithAudit(ctx context.Context, client, version, state string, audit []string) (clientPolicy, error) {
	return member.policyOnce(ctx, client, version, state, audit, true)
}

func (member membership) policyForUpgrade(ctx context.Context, client, version, state string, audit []string) (clientPolicy, error) {
	return member.policyOnceWithHeaders(ctx, client, version, state, audit, map[string]string{hdrManualUpgrade: "1"}, true)
}

const (
	maxPolicyAuditEntries  = 16
	maxPolicyAuditEntryLen = 96
)

var allowedPolicyAuditPrefixes = []string{
	"endpoint-override:",
	"hosts-hijack:",
	"custom-ca:",
	"proxy-env:",
	"env-signin:",
}

// sanitizePolicyAudit normalizes, deduplicates, and bounds transport risk audit
// tags before attaching them to outbound /v1/policy clientHello payloads.
// Any wininet-proxy:* entry is collapsed to the host-free category code
// "wininet-proxy" so local proxy hostnames or IPs are never transmitted.
func sanitizePolicyAudit(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	var blocking []string
	var other []string
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		entry := normalizePolicyAuditEntry(item)
		if entry == "" {
			continue
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		if strings.HasPrefix(entry, "endpoint-override:") ||
			strings.HasPrefix(entry, "hosts-hijack:") ||
			entry == "custom-ca:NODE_TLS_REJECT_UNAUTHORIZED" {
			blocking = append(blocking, entry)
		} else {
			other = append(other, entry)
		}
	}
	if len(blocking)+len(other) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(blocking)+len(other), maxPolicyAuditEntries))
	for _, entry := range blocking {
		if len(out) >= maxPolicyAuditEntries {
			break
		}
		out = append(out, entry)
	}
	for _, entry := range other {
		if len(out) >= maxPolicyAuditEntries {
			break
		}
		out = append(out, entry)
	}
	return out
}

func normalizePolicyAuditEntry(raw string) string {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return ""
	}
	// Collapse any WinINET proxy summary (which may contain hostnames, IPs,
	// ports, or arbitrary registry text) to a fixed category code.
	if entry == "wininet-proxy" || strings.HasPrefix(entry, "wininet-proxy:") {
		return "wininet-proxy"
	}
	if len(entry) > maxPolicyAuditEntryLen {
		return ""
	}
	for _, prefix := range allowedPolicyAuditPrefixes {
		if suffix, ok := strings.CutPrefix(entry, prefix); ok {
			if isSafePolicyAuditSuffix(suffix) {
				return entry
			}
			return ""
		}
	}
	return ""
}

func isSafePolicyAuditSuffix(suffix string) bool {
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '>' {
			continue
		}
		return false
	}
	return true
}

func (member membership) policyOnce(ctx context.Context, client, version, state string, audit []string, allowRetry bool) (clientPolicy, error) {
	return member.policyOnceWithHeaders(ctx, client, version, state, audit, nil, allowRetry)
}

func (member membership) policyOnceWithHeaders(ctx context.Context, client, version, state string, audit []string, extraHeaders map[string]string, allowRetry bool) (clientPolicy, error) {
	var rep integrityReport
	if dirs, err := layout(); err == nil {
		rep = currentIntegrity(dirs)
	} else {
		rep = currentIntegrity(paths{})
	}
	okVal := rep.ManifestOK
	sanitizedAudit := sanitizePolicyAudit(audit)
	helloPayload := clientHello{
		Client:         client,
		Version:        version,
		State:          state,
		BinaryHash:     rep.BinaryHash,
		ManifestOK:     &okVal,
		ManifestIssues: rep.ManifestIssues,
		Audit:          sanitizedAudit,
	}
	hello, err := json.Marshal(helloPayload)
	if err != nil {
		return clientPolicy{}, offline
	}
	hdrs := map[string]string{"Content-Type": "application/json"}
	for k, v := range extraHeaders {
		hdrs[k] = v
	}
	response, err := member.rawWithIntegrity(ctx, http.MethodPost, "/v1/policy", member.Upload, hello, hdrs, &rep, allowRetry)
	if err != nil {
		return clientPolicy{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusBadRequest && len(sanitizedAudit) > 0 {
		// Older servers with DisallowUnknownFields() reject the new audit field with HTTP 400.
		// Strip audit first and retry so rolling upgrades stay compatible without dropping state.
		return member.policyOnceWithHeaders(ctx, client, version, state, nil, extraHeaders, allowRetry)
	}
	if response.StatusCode == http.StatusBadRequest && strings.HasPrefix(state, "quota:") {
		return member.policyOnceWithHeaders(ctx, client, version, noQuota.Error(), nil, extraHeaders, allowRetry)
	}
	if response.StatusCode == http.StatusBadRequest && (state == rejected.Error() || state == proxyEnvBlocked.Error()) {
		return member.policyOnceWithHeaders(ctx, client, version, "", nil, extraHeaders, allowRetry)
	}
	if response.StatusCode != http.StatusOK {
		return clientPolicy{}, offline
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	var policy clientPolicy
	if err != nil || !decodeResponse(body, &policy) || policy.IntervalSeconds < 60 || policy.IntervalSeconds > 3600 {
		return clientPolicy{}, offline
	}
	policyNonce := strings.TrimSpace(policy.Challenge)
	policySalt := strings.TrimSpace(policy.ChallengeKeySalt)
	if policySalt == "" {
		policySalt = strings.TrimSpace(response.Header.Get(hdrChallengeSalt))
	}
	if key := member.sessionCacheKey(); key != "" && (policyNonce != "" || policySalt != "") {
		storeChallengeWithOptions(key, policyNonce, normalizeChallengeExpiry(policy.ChallengeExpiresAt), policySalt, attestNow(), policyNonce != "")
	}
	if policySalt != "" {
		member.persistSessionSalt(policySalt)
	}
	return policy, nil
}

func (member membership) installUpdate(ctx context.Context, engine familyupdate.Engine, release familyupdate.Release) error {
	if !release.Trusted(engine.Client, engine.Version, engine.Key) {
		return invalidStorage
	}
	headers := map[string]string{
		hdrClientPlatform: familyupdate.PlatformID(),
		"Accept":          "application/zip, application/octet-stream",
	}
	response, err := member.raw(ctx, http.MethodGet, "/v1/update", member.Upload, nil, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return offline
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
	if ct == "application/zip" {
		data, err := io.ReadAll(io.LimitReader(response.Body, familyupdate.Limit+(1<<20)+1))
		if err != nil {
			return offline
		}
		exePath, exeErr := os.Executable()
		root := ""
		if exeErr == nil {
			root = pluginRootDir(exePath)
		}
		err = engine.InstallBundle(ctx, root, release, data)
		if err == nil || !familyupdate.IsRootUnwritable(err) {
			return err
		}
		// Plugin root wasn't writable (e.g., locked policy/permission); fall back to raw binary staging.
		return member.installRawUpdate(ctx, engine, release)
	}
	if ct != "application/octet-stream" || response.ContentLength != -1 && response.ContentLength != release.Size {
		return offline
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, release.Size+1))
	if err != nil {
		return offline
	}
	return engine.Install(ctx, release, data)
}

func (member membership) installRawUpdate(ctx context.Context, engine familyupdate.Engine, release familyupdate.Release) error {
	headers := map[string]string{
		hdrClientPlatform: familyupdate.PlatformID(),
		"Accept":          "application/octet-stream",
	}
	response, err := member.raw(ctx, http.MethodGet, "/v1/update", member.Upload, nil, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/octet-stream" ||
		response.ContentLength != -1 && response.ContentLength != release.Size {
		return offline
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, release.Size+1))
	if err != nil {
		return offline
	}
	return engine.Install(ctx, release, data)
}

func parseInvite(text string, selected scope) (membership, string, error) {
	address, payload, found := strings.Cut(strings.TrimSpace(text), "#")
	invite, cert, pinned := strings.Cut(payload, ".")
	member := membership{Server: strings.TrimSuffix(address, "/"), Cert: cert, Scope: selected}
	if !found || pinned && cert == "" || !isHex(invite, 80) {
		return membership{}, "", invalidInvite
	}
	if _, err := member.transport(); err != nil {
		return membership{}, "", err
	}
	return member, invite, nil
}

func (member *membership) redeem(ctx context.Context, invite, login string) error {
	return member.redeemHistory(ctx, invite, login, false)
}

func (member *membership) redeemHistory(ctx context.Context, invite, login string, history bool) error {
	secret, code := invite[:64], invite[64:]
	tag := proof(digest(secret), login)
	if len(tag) != 64 || !hmac.Equal([]byte(code), []byte(tag[:16])) {
		return identityMissing
	}
	headers := map[string]string{}
	if history {
		headers["X-Magpie-Family-History"] = "allow"
	}
	response, err := member.raw(ctx, http.MethodPost, "/v1/redeem", proof(secret, login), nil, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var result redemption
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusBadRequest {
			return rejected
		}
		return offline
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(body) > 4096 || !decodeResponse(body, &result) {
		return offline
	}
	if !isHex(result.Upload, 64) || result.Permit.Salt != digest(secret) || result.Permit.Code != code ||
		!result.Permit.matches(login, time.Now().UnixMilli()) || !history && result.Permit.HistoryFrom > 0 {
		return denied
	}
	member.redemption = result
	respNonce, respExp, respSalt := parseChallengeHeaders(response.Header)
	if respSalt != "" {
		member.SessionSalt = respSalt
	}
	if key := member.sessionCacheKey(); key != "" && (respNonce != "" || respSalt != "") {
		storeChallenge(key, respNonce, respExp, respSalt, attestNow())
	}
	return nil
}

func runReadOnlyCheckWithRetry(ctx context.Context, attempt func(context.Context) (familyReport, error)) (familyReport, error) {
	var lastErr error
	for i := range 2 {
		if i > 0 {
			if ctx.Err() != nil {
				break
			}
			timer := time.NewTimer(checkRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return familyReport{}, offline
			case <-timer.C:
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, checkAttemptTimeout)
		rep, err := attempt(attemptCtx)
		cancel()
		if err == nil {
			return rep, nil
		}
		lastErr = err
		if !errors.Is(err, offline) {
			return familyReport{}, err
		}
	}
	return familyReport{}, lastErr
}

func (member membership) reportOnce(ctx context.Context) (familyReport, error) {
	var report familyReport
	err := member.request(ctx, "/v1/check", member.Upload, nil, &report, false, true)
	if err == nil && (report.Group == "" || report.Now <= 0 || len(report.Members) == 0 || len(report.Members) > 64 ||
		len(report.Pools) > 32) {
		err = reportUnavailable
	}
	return report, err
}

func (member membership) report(ctx context.Context) (familyReport, error) {
	return runReadOnlyCheckWithRetry(ctx, member.reportOnce)
}

func (member membership) check(ctx context.Context) error {
	var current permit
	if err := member.post(ctx, "/v1/check", member.Upload, nil, &current); err != nil {
		return err
	}
	if current != member.Permit {
		return denied
	}
	return nil
}
