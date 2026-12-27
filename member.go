package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	authorizationFile = "membership.dat"
	stateFile         = "state.dat"
	anchorFile        = "anchors.json"
	verifiedCallsFile = "verified-calls.json"
	historyFile       = "history.json"
	quotaCacheFile    = "quota.json"
)

type stateData struct {
	Next      int64          `json:"next,omitempty"`
	Retry     int64          `json:"retry,omitempty"`
	LastState string         `json:"last,omitempty"`
	Sent      int64          `json:"sent,omitempty"`
	Interval  int            `json:"interval,omitempty"`
	Version   string         `json:"version,omitempty"`
	Update    string         `json:"update,omitempty"`
	Skipped   map[string]int `json:"skipped,omitempty"`
	Audit     []string       `json:"audit,omitempty"`
	Pending   *snapshot      `json:"pending,omitempty"`
}

type reportStatus struct {
	State       string         `json:"state"`
	Server      string         `json:"server,omitempty"`
	Until       int64          `json:"until,omitempty"`
	HistoryFrom int64          `json:"historyFrom,omitempty"`
	Scope       scope          `json:"scope"`
	Sent        int64          `json:"sent,omitempty"`
	Next        int64          `json:"next,omitempty"`
	Retry       int64          `json:"retry,omitempty"`
	Interval    int            `json:"intervalSeconds,omitempty"`
	Version     string         `json:"version,omitempty"`
	Update      string         `json:"update,omitempty"`
	Pending     bool           `json:"pending,omitempty"`
	Skipped     map[string]int `json:"skipped,omitempty"`
	Audit       []string       `json:"audit,omitempty"`
}

func (dirs paths) currentStatus() reportStatus {
	_, status := dirs.loadStatus()
	return status
}

func (dirs paths) loadStatus() (membership, reportStatus) {
	st := reportStatus{}
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.State = "storage"
		} else {
			st.State = "off"
		}
		return membership{}, st
	}
	st.Server, st.Until, st.Scope = member.Server, member.Permit.Until, member.Scope
	st.HistoryFrom = member.Permit.HistoryFrom
	st.Version = version
	var saved stateData
	if dirs.load(stateFile, &saved) == nil {
		st.Sent, st.Next, st.Retry, st.Pending = saved.Sent, saved.Next, saved.Retry, saved.Pending != nil
		st.Interval, st.Update = saved.Interval, saved.Update
		st.State = saved.LastState
		if saved.Skipped != nil {
			st.Skipped = saved.Skipped
		}
		if len(saved.Audit) > 0 {
			st.Audit = saved.Audit
		}
	}
	if st.Interval < 60 || st.Interval > 3600 {
		st.Interval = 300
	}
	if st.State == "" {
		st.State = "waiting"
	}
	if member.Scope == (scope{}) {
		st.State = readOnly.Error()
	}
	return member, st
}

func (dirs paths) join(inviteText string, selected scope) (reportStatus, error) {
	return dirs.joinHistory(inviteText, selected, true)
}

func (dirs paths) joinHistory(inviteText string, selected scope, history bool) (reportStatus, error) {
	member, invite, err := parseInvite(inviteText, selected)
	if err != nil {
		return reportStatus{State: "invite"}, err
	}
	login := dirs.login()
	if login == "" {
		return reportStatus{State: "identity"}, identityMissing
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	unlock, err := dirs.lock()
	if err != nil {
		return reportStatus{State: "busy"}, err
	}
	defer unlock()
	if err := member.redeemHistory(ctx, invite, login, history && selected != (scope{})); err != nil {
		return reportStatus{State: err.Error()}, err
	}
	if dirs.login() != login {
		return reportStatus{State: "identity"}, identityMissing
	}
	// Acquire remaining locks in global order (sync.lock -> verified-calls.lock -> personal-view.lock)
	// before mutating or removing any state files; never fall back to lockless deletion.
	unlockVerified, err := dirs.lockExclusive(ctx, verifiedCallsLockFile, stateLockTimeout)
	if err != nil {
		if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return reportStatus{State: "busy"}, err
		}
		return reportStatus{State: "storage"}, err
	}
	defer unlockVerified()
	unlockView, err := dirs.lockExclusive(ctx, personalViewLockFile, stateLockTimeout)
	if err != nil {
		if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return reportStatus{State: "busy"}, err
		}
		return reportStatus{State: "storage"}, err
	}
	defer unlockView()
	if ensureDataDir(dirs.data) != nil || dirs.save(authorizationFile, member) != nil || dirs.writeStorageSeal() != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	// A fresh invitation starts a clean schedule; anchors and verified-calls are
	// kept only when they already belong to the same signed-in account.
	var cleanupErr error
	for _, name := range []string{stateFile, personalFile} {
		if err := removeFileWithRetry(filepath.Join(dirs.data, name)); err != nil && cleanupErr == nil {
			cleanupErr = err
		}
	}
	if err := dirs.pruneForeignVerifiedCallsUnlocked(login); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if err := removeFileWithRetry(filepath.Join(dirs.data, personalViewFile)); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if cleanupErr != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	return dirs.currentStatus(), nil
}

func (dirs paths) stop(reason string) reportStatus {
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	// Caller already holds sync.lock; acquire remaining locks in global order
	// and release in reverse order without removing lock files themselves.
	// Never degrade to lockless deletion if any required lock cannot be acquired.
	for _, lockName := range []string{desktopEvidenceLockFile, verifiedCallsLockFile, quotaLockFile, personalViewLockFile} {
		unlock, err := dirs.lockExclusive(ctx, lockName, stateLockTimeout)
		if err != nil {
			if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
				return reportStatus{State: "busy"}
			}
			return reportStatus{State: invalidStorage.Error()}
		}
		defer unlock()
	}
	// Remove authorizationFile first so any concurrent writer fails dirs.guard().
	var firstErr error
	authRemoved := false
	for _, name := range []string{authorizationFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile, storageSealFile} {
		err := removeFileWithRetry(filepath.Join(dirs.data, name))
		if name == authorizationFile && err == nil {
			authRemoved = true
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if authRemoved {
		dirs.clearStorageKey()
	}
	if firstErr != nil {
		return reportStatus{State: invalidStorage.Error()}
	}
	return reportStatus{State: reason}
}

func (dirs paths) stopWithConsent(consent bool) reportStatus {
	if !consent {
		return reportStatus{State: "invite"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	unlock, err := dirs.lockExclusive(ctx, syncLockFile, stateLockTimeout)
	if err != nil {
		return reportStatus{State: "busy"}
	}
	defer unlock()
	return dirs.stop("off")
}

func (dirs paths) guard(member membership, login string, now time.Time) error {
	var current membership
	if dirs.load(authorizationFile, &current) != nil || !current.sameAuthorization(member) {
		return invalidStorage
	}
	if now.UnixMilli() >= member.Permit.Until {
		return denied
	}
	if !member.Permit.matches(login, now.UnixMilli()) || dirs.login() != login {
		return identityMissing
	}
	return nil
}

func (dirs paths) syncRun(force bool) reportStatus {
	st := reportStatus{State: "off", Version: version}
	unlock, err := dirs.lock()
	if err != nil {
		st.State = "busy"
		return st
	}
	defer unlock()
	now := time.Now()
	var member membership
	if err := dirs.load(authorizationFile, &member); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.State = "storage"
		}
		return st
	}
	st.Server, st.Until, st.Scope = member.Server, member.Permit.Until, member.Scope
	st.HistoryFrom = member.Permit.HistoryFrom
	var saved stateData
	if err := dirs.load(stateFile, &saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		st.State = "storage"
		return st
	}
	st.Sent, st.Next, st.Retry, st.Pending = saved.Sent, saved.Next, saved.Retry, saved.Pending != nil
	if saved.Interval < 60 || saved.Interval > 3600 {
		saved.Interval = 300
	}
	st.Interval, st.Update, st.Skipped, st.Audit = saved.Interval, saved.Update, saved.Skipped, saved.Audit
	if now.UnixMilli() >= member.Permit.Until {
		return dirs.stop("expired")
	}
	login := dirs.login()
	if login == "" || !member.Permit.matches(login, now.UnixMilli()) {
		return dirs.fail(&saved, st, identityMissing, now)
	}
	if member.Scope.CLI && !member.Scope.Desktop && dirs.cliLogin() == "" {
		return dirs.fail(&saved, st, identityMissing, now)
	}
	prevAudit := saved.Audit
	audit := runEnvAudit()
	saved.Audit = audit.diagnosticSummary()
	st.Audit = saved.Audit
	if audit.Blocked {
		skips := map[string]int{proxyEnvBlocked.Error(): 1}
		if len(audit.EndpointVars) > 0 {
			skips["env-endpoint-override"] = len(audit.EndpointVars)
		}
		if len(audit.HostsHijacks) > 0 {
			skips["hosts-hijack"] = len(audit.HostsHijacks)
		}
		st.Skipped = skips
		saved.Skipped = skips
		shouldReportPolicy := force ||
			saved.LastState != proxyEnvBlocked.Error() ||
			policyAuditChanged(prevAudit, saved.Audit) ||
			saved.Next <= now.UnixMilli()
		if !shouldReportPolicy {
			st.State = proxyEnvBlocked.Error()
			return st
		}
		saved.Version = version
		if err := dirs.guard(member, login, now); err != nil {
			return dirs.fail(&saved, st, err, now)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		plan, policyErr := member.policyWithAudit(ctx, clientKind, version, proxyEnvBlocked.Error(), saved.Audit)
		if errors.Is(policyErr, denied) {
			return dirs.stop("denied")
		}
		if policyErr == nil {
			saved.Interval = plan.IntervalSeconds
			st.Interval = plan.IntervalSeconds
		}
		return dirs.fail(&saved, st, proxyEnvBlocked, now)
	}
	if !force && saved.Version == version && saved.Next > now.UnixMilli() {
		st.State = saved.LastState
		if st.State == "" {
			st.State = "waiting"
		}
		return st
	}
	saved.Version = version
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := dirs.guard(member, login, now); err != nil {
		return dirs.fail(&saved, st, err, now)
	}
	state := saved.LastState
	if saved.Update == "failed" {
		state = "update-failed"
	}
	plan, policyErr := member.policyWithAudit(ctx, clientKind, version, state, saved.Audit)
	if policyErr == nil {
		saved.Interval = plan.IntervalSeconds
		st.Interval = plan.IntervalSeconds
		saved.Update = ""
		if plan.Update != nil && releasePublicKey != "" {
			saved.Update = "failed"
			if member.installUpdate(ctx, dirs.engine(), *plan.Update) == nil {
				saved.Update = plan.Update.Version
			}
		}
		st.Update = saved.Update
		if !plan.UploadAllowed {
			return dirs.fail(&saved, st, readOnly, now)
		}
	}
	if member.Scope == (scope{}) {
		if errors.Is(policyErr, denied) {
			_, policyErr = member.report(ctx)
		}
		if policyErr != nil {
			return dirs.fail(&saved, st, policyErr, now)
		}
		return dirs.fail(&saved, st, readOnly, now)
	}
	verify := func() error {
		if runEnvAudit().Blocked {
			return proxyEnvBlocked
		}
		if err := dirs.guard(member, login, time.Now()); err != nil {
			return err
		}
		if err := member.check(ctx); err != nil {
			return err
		}
		if runEnvAudit().Blocked {
			return proxyEnvBlocked
		}
		return dirs.guard(member, login, time.Now())
	}
	if err := verify(); err != nil {
		return dirs.fail(&saved, st, err, now)
	}
	if saved.Pending != nil && saved.Pending.Basis == basis && saved.Pending.At >= member.Permit.From && now.UnixMilli()-saved.Pending.At < (24*time.Hour).Milliseconds() {
		if err := member.post(ctx, "/v1/usage", member.Upload, saved.Pending, nil); err != nil {
			if !errors.Is(err, rejected) {
				return dirs.fail(&saved, st, err, now)
			}
			saved.Pending = nil
		} else {
			book := dirs.loadBook(member)
			book.update(*saved.Pending)
			bookErr := dirs.saveBook(book)
			saved.Pending = nil
			out := dirs.sent(&saved, st, time.Now())
			if bookErr != nil && out.State == "sent" {
				out.State = invalidStorage.Error()
			}
			return out
		}
	}
	saved.Pending = nil
	quota, quotaErr := dirs.quotaWithErr(ctx, member, login)
	if quotaErr != nil && !isQuotaDiagnostic(quotaErr) {
		return dirs.fail(&saved, st, quotaErr, time.Now())
	}
	now = time.Now()
	var pools []reading
	if quotaErr == nil {
		var readings []reading
		readings, quotaErr = parseUsageWithReason([]byte(quota.Raw), login, member.Permit, quota.At)
		if quotaErr == nil {
			pools = choosePools(readings, member.Permit, now.UnixMilli())
			if len(pools) == 0 {
				quotaErr = quotaNoReset
			}
		}
	}
	if len(pools) == 0 {
		serverReport, repErr := member.report(ctx)
		if repErr == nil {
			now = time.Now()
			pools = serverFallbackPools(serverReport, member.Permit, now.UnixMilli())
		} else if errors.Is(repErr, denied) || errors.Is(repErr, integrityRejected) {
			return dirs.fail(&saved, st, repErr, time.Now())
		}
	}
	if len(pools) == 0 {
		if quotaErr == nil {
			quotaErr = noQuota
		}
		return dirs.fail(&saved, st, quotaErr, now)
	}
	book := dirs.loadBook(member)
	usageFrom := time.UnixMilli(member.Permit.usageFrom())
	liveCalls, skips, rejectedIDs := dirs.evidenceWithConflicts(ctx, member.Scope, login, dirs.loadAnchorsContext(ctx), usageFrom, now)
	calls := liveCalls
	if ctx.Err() == nil {
		calls = dirs.mergeVerifiedCallsReadOnlyContext(ctx, login, liveCalls, rejectedIDs, usageFrom, now)
	}
	st.Skipped = skips
	saved.Skipped = skips
	report, personal, err := dirs.collect(member, login, pools, calls, book, now)
	if len(skips) > 0 {
		for index := range personal.Samples {
			personal.Samples[index].Partial = true
		}
	}
	if err != nil {
		if errors.Is(err, noEvidence) && ctx.Err() == nil && dirs.guard(member, login, time.Now()) == nil {
			_ = dirs.save(personalFile, personal)
		}
		return dirs.fail(&saved, st, err, now)
	}
	if err := verify(); err != nil {
		return dirs.fail(&saved, st, err, now)
	}
	if ctx.Err() == nil {
		_ = dirs.persistDesktopProofsContext(ctx, login, liveCalls, now)
		if _, mergeErr := dirs.mergeAndPersistVerifiedCallsWithErr(ctx, login, liveCalls, rejectedIDs, usageFrom, now); mergeErr != nil {
			if errors.Is(mergeErr, errLockTimeout) {
				st.State = "busy"
				return st
			}
			return dirs.fail(&saved, st, mergeErr, now)
		}
	}
	err = member.post(ctx, "/v1/usage", member.Upload, &report, nil)
	if err == nil || errors.Is(err, offline) {
		_ = dirs.save(personalFile, personal)
	}
	if err != nil {
		if errors.Is(err, offline) {
			saved.Pending = &report
		}
		return dirs.fail(&saved, st, err, now)
	}
	book.update(report)
	bookErr := dirs.saveBook(book)
	out := dirs.sent(&saved, st, time.Now())
	if bookErr != nil && out.State == "sent" {
		out.State = invalidStorage.Error()
	}
	return out
}

func (dirs paths) sent(saved *stateData, st reportStatus, now time.Time) reportStatus {
	if saved.Interval < 60 || saved.Interval > 3600 {
		saved.Interval = 300
	}
	saved.LastState = "sent"
	saved.Sent = now.UnixMilli()
	saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
	saved.Retry = 0
	saved.Pending = nil
	st.State, st.Sent, st.Next, st.Retry, st.Pending, st.Audit = "sent", saved.Sent, saved.Next, 0, false, saved.Audit
	if dirs.save(stateFile, saved) != nil {
		st.State = invalidStorage.Error()
	}
	return st
}

func (dirs paths) fail(saved *stateData, st reportStatus, err error, now time.Time) reportStatus {
	st.Pending = saved.Pending != nil
	switch {
	case errors.Is(err, offline):
		retry := time.Duration(saved.Retry) * time.Millisecond
		retry = min(5*time.Minute, max(15*time.Second, retry*2))
		saved.Retry = int64(retry / time.Millisecond)
		saved.Next = now.Add(retry).UnixMilli()
		st.State = "offline"
	case errors.Is(err, denied):
		return dirs.stop("denied")
	case errors.Is(err, readOnly):
		saved.Pending, saved.Retry = nil, 0
		if saved.Interval < 60 || saved.Interval > 3600 {
			saved.Interval = 300
		}
		saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
		st.State, st.Pending = readOnly.Error(), false
	case errors.Is(err, rejected):
		saved.Pending, saved.Retry = nil, 0
		if saved.Interval < 60 || saved.Interval > 3600 {
			saved.Interval = 300
		}
		saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
		st.State, st.Pending = rejected.Error(), false
	default:
		saved.Retry = 0
		if saved.Interval < 60 || saved.Interval > 3600 {
			saved.Interval = 300
		}
		saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
		st.State = err.Error()
	}
	saved.LastState = st.State
	st.Next, st.Retry, st.Sent, st.Interval, st.Update, st.Audit = saved.Next, saved.Retry, saved.Sent, saved.Interval, saved.Update, saved.Audit
	if dirs.save(stateFile, saved) != nil {
		if !errors.Is(err, offline) {
			st.State = invalidStorage.Error()
		}
	}
	return st
}

// due reports whether a sync is scheduled now.
func (dirs paths) due(now time.Time) bool {
	var member membership
	if dirs.load(authorizationFile, &member) != nil {
		return false
	}
	var saved stateData
	_ = dirs.load(stateFile, &saved)
	return saved.Version != version || saved.Next <= now.UnixMilli()
}

type quotaCache struct {
	At      int64  `json:"at"`
	Raw     string `json:"raw"`
	Binding string `json:"binding"`
}

var usageSource func(context.Context, paths) []byte
var usageSourceErr func(context.Context, paths) ([]byte, error)

func isQuotaDiagnostic(err error) bool {
	return errors.Is(err, noQuota) ||
		errors.Is(err, quotaNoExe) ||
		errors.Is(err, quotaTimeout) ||
		errors.Is(err, quotaExecErr) ||
		errors.Is(err, quotaParseErr) ||
		errors.Is(err, quotaEmailMismatch) ||
		errors.Is(err, quotaNoReset)
}

func (dirs paths) fetchUsage(ctx context.Context) []byte {
	raw, _ := dirs.fetchUsageWithErr(ctx)
	return raw
}

func (dirs paths) fetchUsageWithErr(ctx context.Context) ([]byte, error) {
	if usageSourceErr != nil {
		raw, err := usageSourceErr(ctx, dirs)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, quotaTimeout
			}
			if isQuotaDiagnostic(err) {
				return nil, err
			}
			return nil, quotaExecErr
		}
		return raw, nil
	}
	if usageSource != nil {
		raw := usageSource(ctx, dirs)
		if raw == nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, quotaTimeout
			}
			return nil, quotaExecErr
		}
		return raw, nil
	}
	return dirs.runUsageWithErr(ctx)
}

// quota returns the weekly quota document from `agy usage`, cached for two
// minutes so repeated hooks do not re-run the CLI.
func (dirs paths) quota(ctx context.Context, member membership, login string) quotaCache {
	cached, _ := dirs.quotaWithTimeoutErr(ctx, member, login, 25*time.Second)
	return cached
}

func (dirs paths) quotaWithErr(ctx context.Context, member membership, login string) (quotaCache, error) {
	return dirs.quotaWithTimeoutErr(ctx, member, login, 25*time.Second)
}

// localQuota reads local `agy usage` with a bounded timeout suitable for live
// panel display overlay (reusing the same 2-minute bound quota cache).
func (dirs paths) localQuota(ctx context.Context, member membership, login string) quotaCache {
	cached, _ := dirs.quotaWithTimeoutErr(ctx, member, login, 10*time.Second)
	return cached
}

const (
	quotaCacheTTL        = 2 * time.Minute
	quotaOverlayFallback = 10 * time.Minute
)

func (dirs paths) readCachedQuota(member membership, login string, maxAge time.Duration) (quotaCache, bool) {
	return dirs.readCachedQuotaContext(context.Background(), member, login, maxAge, stateLockTimeout)
}

func (dirs paths) readCachedQuotaContext(ctx context.Context, member membership, login string, maxAge time.Duration, lockTimeout time.Duration) (quotaCache, bool) {
	binding := member.localBinding(login)
	var cached quotaCache
	var migrated bool
	var err error
	if unlock, lockErr := dirs.lockShared(ctx, quotaLockFile, lockTimeout); lockErr == nil {
		migrated, err = dirs.loadMigrating(quotaCacheFile, &cached)
		unlock()
	} else {
		return quotaCache{}, false
	}
	if err == nil && cached.Binding == binding && cached.Raw != "" {
		if age := time.Now().UnixMilli() - cached.At; cached.At >= member.Permit.From && age >= 0 && age <= maxAge.Milliseconds() {
			if migrated {
				if unlock, lockErr := dirs.lockExclusive(ctx, quotaLockFile, lockTimeout); lockErr == nil {
					var fresh quotaCache
					if stillMigrated, freshErr := dirs.loadMigrating(quotaCacheFile, &fresh); freshErr == nil && stillMigrated && fresh.Binding == binding && fresh.Raw != "" {
						_ = dirs.migrateLegacyStorage(quotaCacheFile, fresh)
						cached = fresh
					}
					unlock()
				}
			}
			return cached, true
		}
	}
	return quotaCache{}, false
}

func (dirs paths) quotaWithTimeoutErr(ctx context.Context, member membership, login string, timeout time.Duration) (quotaCache, error) {
	if cached, ok := dirs.readCachedQuotaContext(ctx, member, login, quotaCacheTTL, min(timeout, stateLockTimeout)); ok {
		return cached, nil
	}
	// Never hold quota.lock while invoking external agy.exe subprocess.
	binding := member.localBinding(login)
	run, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := dirs.fetchUsageWithErr(run)
	if err != nil {
		return quotaCache{}, err
	}
	if raw == nil {
		return quotaCache{}, quotaExecErr
	}
	cached := quotaCache{At: time.Now().UnixMilli(), Raw: string(raw), Binding: binding}
	if unlock, lockErr := dirs.lockExclusive(ctx, quotaLockFile, stateLockTimeout); lockErr == nil {
		defer unlock()
		if guardErr := dirs.guard(member, login, time.Now()); guardErr != nil {
			return quotaCache{}, guardErr
		}
		_ = dirs.save(quotaCacheFile, cached)
		return cached, nil
	}
	if guardErr := dirs.guard(member, login, time.Now()); guardErr != nil {
		return quotaCache{}, guardErr
	}
	return cached, nil
}

var usageEnvAllowlist = []string{
	"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "APPDATA", "LOCALAPPDATA",
	"USERPROFILE", "HOME", "USER", "LOGNAME", "PATH", "PROGRAMDATA", "LANG", "COMSPEC",
	"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
}

func policyAuditChanged(prev, curr []string) bool {
	a := sanitizePolicyAudit(prev)
	b := sanitizePolicyAudit(curr)
	if len(a) != len(b) {
		return true
	}
	slices.Sort(a)
	slices.Sort(b)
	return !slices.Equal(a, b)
}

func usageEnvDenylist() map[string]bool {
	deniedVars := make(map[string]bool, len(agyEnvSignIns)+len(endpointOverrideEnvVars)+len(customCAEnvVars))
	for _, list := range [][]string{agyEnvSignIns, endpointOverrideEnvVars, customCAEnvVars} {
		for _, name := range list {
			deniedVars[strings.ToUpper(name)] = true
		}
	}
	return deniedVars
}

func usageEnv(environ []string) []string {
	allowed := make(map[string]bool, len(usageEnvAllowlist))
	for _, name := range usageEnvAllowlist {
		allowed[strings.ToUpper(name)] = true
	}
	deniedVars := usageEnvDenylist()
	var env []string
	seen := map[string]bool{}
	for _, entry := range environ {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || val == "" {
			continue
		}
		upper := strings.ToUpper(key)
		if deniedVars[upper] || !allowed[upper] || seen[upper] {
			continue
		}
		seen[upper] = true
		env = append(env, key+"="+val)
	}
	return env
}

func (dirs paths) runUsage(ctx context.Context) []byte {
	raw, _ := dirs.runUsageWithErr(ctx)
	return raw
}

type limitedWriter struct {
	buffer *bytes.Buffer
	limit  int
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	if w.buffer.Len()+len(data) > w.limit {
		return 0, refreshFailed
	}
	return w.buffer.Write(data)
}
