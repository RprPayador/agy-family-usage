package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	authorizationFile = "membership.dat"
	stateFile         = "state.dat"
	anchorFile        = "anchors.json"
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
	handle, err := dirs.lock()
	if err != nil {
		return reportStatus{State: "busy"}, err
	}
	defer windows.CloseHandle(handle)
	if err := member.redeemHistory(ctx, invite, login, history && selected != (scope{})); err != nil {
		return reportStatus{State: err.Error()}, err
	}
	if dirs.login() != login {
		return reportStatus{State: "identity"}, identityMissing
	}
	if os.MkdirAll(dirs.data, 0700) != nil || dirs.save(authorizationFile, member) != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	// A fresh invitation starts a clean schedule; anchors are kept only when
	// they already belong to the same signed-in account.
	_ = os.Remove(filepath.Join(dirs.data, stateFile))
	_ = os.Remove(filepath.Join(dirs.data, personalFile))
	_ = os.Remove(filepath.Join(dirs.data, personalViewFile))
	return dirs.currentStatus(), nil
}

func (dirs paths) stop(reason string) reportStatus {
	for _, name := range []string{authorizationFile, stateFile, anchorFile, historyFile, quotaCacheFile, personalFile, personalViewFile} {
		_ = os.Remove(filepath.Join(dirs.data, name))
	}
	return reportStatus{State: reason}
}

func (dirs paths) stopWithConsent(consent bool) reportStatus {
	if !consent {
		return reportStatus{State: "invite"}
	}
	handle, err := dirs.lock()
	if err != nil {
		return reportStatus{State: "busy"}
	}
	defer windows.CloseHandle(handle)
	return dirs.stop("off")
}

func (dirs paths) guard(member membership, login string, now time.Time) error {
	var current membership
	if dirs.load(authorizationFile, &current) != nil || current != member {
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
	handle, err := dirs.lock()
	if err != nil {
		st.State = "busy"
		return st
	}
	defer windows.CloseHandle(handle)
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
	st.Interval, st.Update, st.Skipped = saved.Interval, saved.Update, saved.Skipped
	if now.UnixMilli() >= member.Permit.Until {
		return dirs.stop("expired")
	}
	login := dirs.login()
	if login == "" || !member.Permit.matches(login, now.UnixMilli()) {
		return dirs.fail(&saved, st, identityMissing, now)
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
	plan, policyErr := member.policy(ctx, clientKind, version, state)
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
		if err := dirs.guard(member, login, time.Now()); err != nil {
			return err
		}
		if err := member.check(ctx); err != nil {
			return err
		}
		return dirs.guard(member, login, time.Now())
	}
	if err := verify(); err != nil {
		return dirs.fail(&saved, st, err, now)
	}
	if saved.Pending != nil && saved.Pending.Basis == basis && saved.Pending.At >= member.Permit.From && now.UnixMilli()-saved.Pending.At < (24*time.Hour).Milliseconds() {
		if err := member.post(ctx, "/v1/usage", member.Upload, saved.Pending, nil); err != nil {
			return dirs.fail(&saved, st, err, now)
		}
		book := dirs.loadBook(member)
		book.update(*saved.Pending)
		dirs.saveBook(book)
		saved.Pending = nil
		return dirs.sent(&saved, st, time.Now())
	}
	saved.Pending = nil
	quota := dirs.quota(ctx, member, login)
	now = time.Now()
	pools := choosePools(parseUsage([]byte(quota.Raw), login, member.Permit, quota.At), member.Permit, now.UnixMilli())
	if len(pools) == 0 {
		return dirs.fail(&saved, st, noQuota, now)
	}
	book := dirs.loadBook(member)
	calls, skips := dirs.evidence(ctx, member.Scope, login, dirs.loadAnchors(), time.UnixMilli(member.Permit.usageFrom()), now)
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
	dirs.saveBook(book)
	return dirs.sent(&saved, st, time.Now())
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
	_ = dirs.save(stateFile, saved)
	st.State, st.Sent, st.Next, st.Retry, st.Pending = "sent", saved.Sent, saved.Next, 0, false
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
	default:
		saved.Retry = 0
		if saved.Interval < 60 || saved.Interval > 3600 {
			saved.Interval = 300
		}
		saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
		st.State = err.Error()
	}
	saved.LastState = st.State
	st.Next, st.Retry, st.Sent, st.Interval, st.Update = saved.Next, saved.Retry, saved.Sent, saved.Interval, saved.Update
	_ = dirs.save(stateFile, saved)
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

func spawnWatch() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "watch")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}

type quotaCache struct {
	At      int64  `json:"at"`
	Raw     string `json:"raw"`
	Binding string `json:"binding"`
}

var usageSource func(context.Context, paths) []byte

func (dirs paths) fetchUsage(ctx context.Context) []byte {
	if usageSource != nil {
		return usageSource(ctx, dirs)
	}
	return dirs.runUsage(ctx)
}

// quota returns the weekly quota document from `agy usage`, cached for two
// minutes so repeated hooks do not re-run the CLI.
func (dirs paths) quota(ctx context.Context, member membership, login string) quotaCache {
	return dirs.quotaWithTimeout(ctx, member, login, 25*time.Second)
}

// localQuota reads local `agy usage` with a bounded timeout suitable for live
// panel display overlay (reusing the same 2-minute bound quota cache).
func (dirs paths) localQuota(ctx context.Context, member membership, login string) quotaCache {
	return dirs.quotaWithTimeout(ctx, member, login, 10*time.Second)
}

func (dirs paths) quotaWithTimeout(ctx context.Context, member membership, login string, timeout time.Duration) quotaCache {
	binding := member.localBinding(login)
	var cached quotaCache
	if readJSON(filepath.Join(dirs.data, quotaCacheFile), 2<<20, &cached) && cached.Binding == binding && cached.Raw != "" {
		if age := time.Now().UnixMilli() - cached.At; cached.At >= member.Permit.From && age >= 0 && age <= 2*60*1000 {
			return cached
		}
	}
	run, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw := dirs.fetchUsage(run)
	if raw == nil || dirs.guard(member, login, time.Now()) != nil {
		return quotaCache{}
	}
	cached = quotaCache{At: time.Now().UnixMilli(), Raw: string(raw), Binding: binding}
	if os.MkdirAll(dirs.data, 0700) == nil {
		_ = writeJSON(filepath.Join(dirs.data, quotaCacheFile), cached)
	}
	return cached
}

func (dirs paths) runUsage(ctx context.Context) []byte {
	exe := filepath.Join(dirs.local, "agy", "bin", "agy.exe")
	if info, err := os.Stat(exe); err != nil || !info.Mode().IsRegular() {
		found, err := exec.LookPath("agy.exe")
		if err != nil {
			return nil
		}
		exe = found
	}
	if os.MkdirAll(dirs.data, 0700) != nil {
		return nil
	}
	run, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(run, exe, "usage", "--output-format", "json")
	cmd.Dir = dirs.data
	for _, name := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOME", "PATH", "PROGRAMDATA", "LANG", "COMSPEC"} {
		if value := os.Getenv(name); value != "" {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var output bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &output, limit: 1 << 20}
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return nil
	}
	return output.Bytes()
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
