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

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

const (
	authorizationFile   = "membership.dat"
	membershipSlotsFile = "membership-slots.dat"
	stateFile           = "state.dat"
	anchorFile          = "anchors.json"
	verifiedCallsFile   = "verified-calls.json"
	historyFile         = "history.json"
	quotaCacheFile      = "quota.json"
)

var syncRunTimeout = 90 * time.Second

type stateData struct {
	Next              int64          `json:"next,omitempty"`
	Retry             int64          `json:"retry,omitempty"`
	LastState         string         `json:"last,omitempty"`
	Sent              int64          `json:"sent,omitempty"`
	Interval          int            `json:"interval,omitempty"`
	Version           string         `json:"version,omitempty"`
	InstalledVersion  string         `json:"installedVersion,omitempty"`
	Update            string         `json:"update,omitempty"`
	AvailableUpdate   string         `json:"availableUpdate,omitempty"`
	ManualTarget      bool           `json:"manualTarget,omitempty"`
	ServerAutoUpgrade *bool          `json:"serverAutoUpgrade,omitempty"`
	Skipped           map[string]int `json:"skipped,omitempty"`
	Audit             []string       `json:"audit,omitempty"`
	Pending           *snapshot      `json:"pending,omitempty"`
	PendingBinding    string         `json:"pendingBinding,omitempty"`
}

func (saved stateData) serverAutoUpgradeAllowed() bool {
	return saved.ServerAutoUpgrade == nil || *saved.ServerAutoUpgrade
}

func normalizeServerAutoUpgrade(v *bool) *bool {
	if v != nil && !*v {
		return boolPtr(false)
	}
	return nil
}

func detectAvailableUpdate(plan clientPolicy, currentVersion, pubKey string) string {
	if plan.Update != nil && pubKey != "" && plan.Update.Trusted(clientKind, currentVersion, pubKey) {
		return plan.Update.Version
	}
	if target := strings.TrimSpace(plan.TargetVersion); familyupdate.Newer(target, currentVersion) {
		return target
	}
	return ""
}

type reportStatus struct {
	State             string         `json:"state"`
	Server            string         `json:"server,omitempty"`
	Until             int64          `json:"until,omitempty"`
	HistoryFrom       int64          `json:"historyFrom,omitempty"`
	Scope             scope          `json:"scope"`
	Sent              int64          `json:"sent,omitempty"`
	Next              int64          `json:"next,omitempty"`
	Retry             int64          `json:"retry,omitempty"`
	Interval          int            `json:"intervalSeconds,omitempty"`
	Version           string         `json:"version,omitempty"`
	InstalledVersion  string         `json:"installedVersion,omitempty"`
	Update            string         `json:"update,omitempty"`
	AvailableUpdate   string         `json:"availableUpdate,omitempty"`
	ManualTarget      bool           `json:"manualTarget,omitempty"`
	AutoUpgrade       *bool          `json:"autoUpgrade,omitempty"`
	ServerAutoUpgrade *bool          `json:"serverAutoUpgrade,omitempty"`
	UpgradeResult     string         `json:"upgradeResult,omitempty"`
	Pending           bool           `json:"pending,omitempty"`
	Skipped           map[string]int `json:"skipped,omitempty"`
	Audit             []string       `json:"audit,omitempty"`
}

func (dirs paths) currentStatus() reportStatus {
	_, status := dirs.loadStatus()
	return status
}

func (dirs paths) slotStatus(slotKey string, slot membershipSlot, allowLegacy bool) reportStatus {
	member := slot.Member
	st := reportStatus{
		Server:            member.Server,
		Until:             member.Permit.Until,
		Scope:             member.Scope,
		HistoryFrom:       member.Permit.HistoryFrom,
		Version:           version,
		AutoUpgrade:       boolPtr(dirs.localAutoUpgradeEnabled()),
		ServerAutoUpgrade: boolPtr(true),
	}
	if saved, _, err := dirs.loadSlotState(slotKey, allowLegacy); err == nil {
		st.Sent, st.Next, st.Retry, st.Pending = saved.Sent, saved.Next, saved.Retry, saved.Pending != nil
		st.Interval, st.Update = saved.Interval, saved.Update
		st.ServerAutoUpgrade = boolPtr(saved.serverAutoUpgradeAllowed())
		if familyupdate.Newer(saved.AvailableUpdate, version) {
			st.AvailableUpdate = saved.AvailableUpdate
			st.ManualTarget = saved.ManualTarget
		}
		st.State = saved.LastState
		if saved.Skipped != nil {
			st.Skipped = saved.Skipped
		}
		if len(saved.Audit) > 0 {
			st.Audit = saved.Audit
		}
	}
	if stagedVer := dirs.engine().ActiveVersion(); familyupdate.Newer(stagedVer, version) {
		if st.Update == "" || familyupdate.Newer(stagedVer, st.Update) {
			st.Update = stagedVer
		}
		if st.AvailableUpdate != "" && !familyupdate.Newer(st.AvailableUpdate, stagedVer) {
			st.AvailableUpdate = ""
			st.ManualTarget = false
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
	return st
}

func (dirs paths) loadStatus() (membership, reportStatus) {
	st := reportStatus{}
	store, _, err := dirs.loadMemberships()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.State = "storage"
		} else {
			st.State = "off"
		}
		return membership{}, st
	}
	if len(store.Slots) == 0 {
		st.State = "off"
		return membership{}, st
	}
	login := dirs.login()
	slotKey, slot, ok := store.slotForLogin(login)
	if !ok {
		st.State = "identity"
		st.Version = version
		return membership{}, st
	}
	return slot.Member, dirs.slotStatus(slotKey, slot, slot.Legacy || len(store.Slots) == 1)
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
	dirs = dirs.withHeldLock(syncLockFile)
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
	dirs = dirs.withHeldLock(verifiedCallsLockFile)
	unlockView, err := dirs.lockExclusive(ctx, personalViewLockFile, stateLockTimeout)
	if err != nil {
		if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return reportStatus{State: "busy"}, err
		}
		return reportStatus{State: "storage"}, err
	}
	defer unlockView()
	dirs = dirs.withHeldLock(personalViewLockFile)
	if ensureDataDir(dirs.data) != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	unlockMembership, err := dirs.lockExclusive(ctx, membershipLockFile, stateLockTimeout)
	if err != nil {
		if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return reportStatus{State: "busy"}, err
		}
		return reportStatus{State: "storage"}, err
	}
	mDirs := dirs.withHeldLock(membershipLockFile)
	store, _, loadErr := mDirs.loadMemberships()
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		unlockMembership()
		if errors.Is(loadErr, errLockTimeout) {
			return reportStatus{State: "busy"}, loadErr
		}
		return reportStatus{State: "storage"}, invalidStorage
	}
	if store.Slots == nil {
		store.Slots = map[string]membershipSlot{}
	}
	slotKey := loginSlotKey(login)
	replacedLegacy := false
	var prevMember membership
	var oldLocalBindings []string
	if oldKey, oldSlot, hadOld := store.slotForLogin(login); hadOld {
		prevMember = oldSlot.Member
		if oldSlot.LocalBinding != "" {
			oldLocalBindings = append(oldLocalBindings, oldSlot.LocalBinding)
		}
		oldLocalBindings = append(oldLocalBindings, oldSlot.LegacyLocalBindings...)
		if oldSlot.Legacy {
			replacedLegacy = true
		}
		if oldKey != slotKey {
			delete(store.Slots, oldKey)
		}
	}
	store.Slots[slotKey] = membershipSlot{
		Binding:         slotKey,
		AnchorBinding:   anchorBinding(login),
		VerifiedBinding: verifiedCallsBinding(login),
		LocalBinding:    member.localBinding(login),
		Member:          member,
	}
	saveErr := mDirs.saveMemberships(store)
	var sealErr error
	if saveErr == nil {
		sealErr = mDirs.writeStorageSeal()
	}
	unlockMembership()
	if saveErr != nil || sealErr != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	// A fresh invitation starts a clean schedule for this account slot only;
	// other accounts' slots, anchors, and verified-calls partitions are preserved.
	var cleanupErr error
	if err := dirs.deleteSlotState(slotKey, replacedLegacy); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if prevMember != (membership{}) {
		oldLocalBindings = append(oldLocalBindings, prevMember.localBinding(login))
	}
	if err := dirs.deletePersonalSlot(personalFile, slotKey, oldLocalBindings...); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if err := dirs.deletePersonalSlot(personalViewFile, slotKey, oldLocalBindings...); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if cleanupErr != nil {
		return reportStatus{State: "storage"}, invalidStorage
	}
	return dirs.currentStatus(), nil
}

func (dirs paths) stop(reason string) reportStatus {
	return dirs.stopAll(reason)
}

func (dirs paths) stopAll(reason string) reportStatus {
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	// Caller already holds sync.lock; acquire remaining locks in global order
	// and release in reverse order without removing lock files themselves.
	// Never degrade to lockless deletion if any required lock cannot be acquired.
	for _, lockName := range []string{desktopEvidenceLockFile, verifiedCallsLockFile, quotaLockFile, personalViewLockFile, membershipLockFile} {
		unlock, err := dirs.lockExclusive(ctx, lockName, stateLockTimeout)
		if err != nil {
			if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
				return reportStatus{State: "busy"}
			}
			return reportStatus{State: invalidStorage.Error()}
		}
		defer unlock()
		dirs = dirs.withHeldLock(lockName)
	}
	// Remove authorizationFile first so any concurrent writer fails dirs.guard().
	var firstErr error
	authRemoved := false
	for _, name := range []string{authorizationFile, membershipSlotsFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile, storageSealFile} {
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

// stopSlot removes a single account slot and its isolated state/ledger
// partitions while leaving all other bound accounts untouched. Only when the
// last remaining slot is removed are all state files and the storage key
// cleared. Caller must already hold sync.lock.
func (dirs paths) stopSlot(slotKey, login, reason string) reportStatus {
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	for _, lockName := range []string{desktopEvidenceLockFile, verifiedCallsLockFile, quotaLockFile, personalViewLockFile, membershipLockFile} {
		unlock, err := dirs.lockExclusive(ctx, lockName, stateLockTimeout)
		if err != nil {
			if errors.Is(err, errLockTimeout) || errors.Is(err, context.DeadlineExceeded) {
				return reportStatus{State: "busy"}
			}
			return reportStatus{State: invalidStorage.Error()}
		}
		defer unlock()
		dirs = dirs.withHeldLock(lockName)
	}
	store, _, err := dirs.loadMemberships()
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(store.Slots) == 0) {
		if err := dirs.guardWrite(authorizationFile); err != nil {
			return reportStatus{State: invalidStorage.Error()}
		}
		var firstErr error
		authRemoved := false
		for _, name := range []string{authorizationFile, membershipSlotsFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile, storageSealFile} {
			rmErr := removeFileWithRetry(filepath.Join(dirs.data, name))
			if name == authorizationFile && rmErr == nil {
				authRemoved = true
			}
			if rmErr != nil && firstErr == nil {
				firstErr = rmErr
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
	if err != nil {
		return reportStatus{State: invalidStorage.Error()}
	}
	slot, found := store.Slots[slotKey]
	if !found && login != "" {
		if k, s, ok := store.slotForLogin(login); ok {
			slotKey, slot, found = k, s, true
		}
	}
	if !found {
		return reportStatus{State: "identity"}
	}
	delete(store.Slots, slotKey)
	if len(store.Slots) == 0 {
		if err := dirs.guardWrite(authorizationFile); err != nil {
			return reportStatus{State: invalidStorage.Error()}
		}
		var firstErr error
		authRemoved := false
		for _, name := range []string{authorizationFile, membershipSlotsFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile, storageSealFile} {
			rmErr := removeFileWithRetry(filepath.Join(dirs.data, name))
			if name == authorizationFile && rmErr == nil {
				authRemoved = true
			}
			if rmErr != nil && firstErr == nil {
				firstErr = rmErr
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
	// Persist updated membership.dat first so any concurrent writer for the
	// removed slot fails dirs.guard().
	if dirs.saveMemberships(store) != nil {
		return reportStatus{State: invalidStorage.Error()}
	}
	anchorKey := slot.AnchorBinding
	verifiedKey := slot.VerifiedBinding
	var localBindings []string
	addBinding := func(b string) {
		if b != "" && !slices.Contains(localBindings, b) {
			localBindings = append(localBindings, b)
		}
	}
	addBinding(slot.LocalBinding)
	for _, b := range slot.LegacyLocalBindings {
		addBinding(b)
	}
	if n := normalize(login); n != "" {
		if anchorKey == "" {
			anchorKey = anchorBinding(n)
		}
		if verifiedKey == "" {
			verifiedKey = verifiedCallsBinding(n)
		}
		addBinding(slot.Member.localBinding(n))
	}
	uploadDigest := ""
	if slot.Member.Upload != "" {
		uploadDigest = digest(slot.Member.Upload)
	}
	dirs.deleteSlotState(slotKey, slot.Legacy)
	dirs.deleteBookForSlot(slotKey, uploadDigest)
	dirs.deleteSlotQuota(slotKey, localBindings...)
	dirs.deletePersonalSlot(personalFile, slotKey, localBindings...)
	dirs.deletePersonalSlot(personalViewFile, slotKey, localBindings...)
	dirs.deleteAnchorAccountUnlocked(anchorKey)
	dirs.deleteVerifiedCallsAccountUnlocked(verifiedKey)
	return reportStatus{State: reason}
}

func (dirs paths) stopWithConsent(consent bool) reportStatus {
	return dirs.stopTargetWithConsent(consent, "", false)
}

func (dirs paths) stopAllWithConsent(consent bool) reportStatus {
	return dirs.stopTargetWithConsent(consent, "", true)
}

func (dirs paths) stopTargetWithConsent(consent bool, target string, all bool) reportStatus {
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
	dirs = dirs.withHeldLock(syncLockFile)
	if all {
		return dirs.stopAll("off")
	}
	store, _, loadErr := dirs.loadMemberships()
	if errors.Is(loadErr, errLockTimeout) {
		return reportStatus{State: "busy"}
	}
	if errors.Is(loadErr, os.ErrNotExist) {
		return dirs.stopAll("off")
	}
	trimmed := strings.TrimSpace(target)
	if loadErr != nil {
		if trimmed != "" {
			return reportStatus{State: invalidStorage.Error()}
		}
		return dirs.stopAll("off")
	}
	if len(store.Slots) == 0 {
		return dirs.stopAll("off")
	}
	if trimmed != "" {
		slotKey, slot, ok := store.slotForTarget(trimmed)
		if !ok {
			return reportStatus{State: "identity"}
		}
		login := ""
		if !isHex(strings.ToLower(trimmed), 64) {
			login = normalize(trimmed)
		} else if cur := dirs.login(); cur != "" && slot.matchesLogin(cur) {
			login = cur
		}
		return dirs.stopSlot(slotKey, login, "off")
	}
	login := dirs.login()
	slotKey, _, ok := store.slotForLogin(login)
	if !ok {
		return reportStatus{State: "identity"}
	}
	return dirs.stopSlot(slotKey, login, "off")
}

func (dirs paths) guard(member membership, login string, now time.Time) error {
	store, _, err := dirs.loadMemberships()
	if err != nil {
		return invalidStorage
	}
	_, slot, ok := store.slotForLogin(login)
	if !ok || !slot.Member.sameAuthorization(member) {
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
	dirs = dirs.withHeldLock(syncLockFile)
	now := time.Now()
	store, migratedMembership, err := dirs.loadMemberships()
	if err != nil {
		if errors.Is(err, errLockTimeout) {
			st.State = "busy"
		} else if !errors.Is(err, os.ErrNotExist) {
			st.State = "storage"
		}
		return st
	}
	if len(store.Slots) == 0 {
		return st
	}
	login := dirs.login()
	slotKey, slot, hasSlot := store.slotForLogin(login)
	if !hasSlot {
		// Silent fail-closed: unbound account does not send /v1/policy, /v1/check,
		// or /v1/usage probes and does not mutate any bound account's state files.
		st.State = identityMissing.Error()
		return st
	}
	member := slot.Member
	canonicalKey := loginSlotKey(login)
	wasLegacy := slot.Legacy
	currentLocalBinding := member.localBinding(login)
	needsMembershipMigration := wasLegacy || migratedMembership || slotKey != canonicalKey || slot.AnchorBinding == "" || slot.VerifiedBinding == "" || slot.LocalBinding != currentLocalBinding
	st.Server, st.Until, st.Scope = member.Server, member.Permit.Until, member.Scope
	st.HistoryFrom = member.Permit.HistoryFrom
	allowLegacyState := wasLegacy || len(store.Slots) == 1
	saved, migratedState, err := dirs.loadSlotState(canonicalKey, allowLegacyState)
	if err != nil {
		if errors.Is(err, errLockTimeout) {
			st.State = "busy"
		} else {
			st.State = "storage"
		}
		return st
	}
	if migratedState {
		if err := dirs.saveSlotState(canonicalKey, saved, allowLegacyState); err != nil && !isReadOnlyStorageGuardErr(err) {
			st.State = "storage"
			return st
		}
	}
	if needsMembershipMigration {
		lockCtx, lockCancel := context.WithTimeout(context.Background(), stateLockTimeout)
		unlockMembership, lockErr := dirs.lockExclusive(lockCtx, membershipLockFile, stateLockTimeout)
		lockCancel()
		if lockErr != nil {
			if errors.Is(lockErr, errLockTimeout) || errors.Is(lockErr, context.DeadlineExceeded) {
				st.State = "busy"
			} else {
				st.State = "storage"
			}
			return st
		}
		mDirs := dirs.withHeldLock(membershipLockFile)
		freshStore, _, freshErr := mDirs.loadMemberships()
		if freshErr != nil {
			unlockMembership()
			if errors.Is(freshErr, errLockTimeout) {
				st.State = "busy"
			} else {
				st.State = "storage"
			}
			return st
		}
		freshKey, freshSlot, freshFound := freshStore.slotForLogin(login)
		if !freshFound {
			unlockMembership()
			st.State = identityMissing.Error()
			return st
		}
		if freshKey != canonicalKey {
			delete(freshStore.Slots, freshKey)
		}
		freshSlot.Binding = canonicalKey
		freshSlot.Legacy = false
		freshSlot.AnchorBinding = anchorBinding(login)
		freshSlot.VerifiedBinding = verifiedCallsBinding(login)
		freshLocalBinding := freshSlot.Member.localBinding(login)
		oldLocalBinding := freshSlot.LocalBinding
		freshSlot.LocalBinding = freshLocalBinding
		if oldLocalBinding != "" && oldLocalBinding != freshLocalBinding {
			freshSlot.addLegacyLocalBinding(oldLocalBinding)
		}
		freshStore.Slots[canonicalKey] = freshSlot
		saveErr := mDirs.saveMemberships(freshStore)
		unlockMembership()
		if saveErr != nil && !isReadOnlyStorageGuardErr(saveErr) {
			st.State = "storage"
			return st
		}
		member = freshSlot.Member
		slotKey = canonicalKey
	}
	st.Sent, st.Next, st.Retry, st.Pending = saved.Sent, saved.Next, saved.Retry, saved.Pending != nil
	if saved.Interval < 60 || saved.Interval > 3600 {
		saved.Interval = 300
	}
	st.Interval, st.Update, st.Skipped, st.Audit = saved.Interval, saved.Update, saved.Skipped, saved.Audit
	st.AutoUpgrade = boolPtr(dirs.localAutoUpgradeEnabled())
	st.ServerAutoUpgrade = boolPtr(saved.serverAutoUpgradeAllowed())
	if familyupdate.Newer(saved.AvailableUpdate, version) {
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
	}
	if stagedVer := dirs.engine().ActiveVersion(); familyupdate.Newer(stagedVer, version) {
		if st.Update == "" || familyupdate.Newer(stagedVer, st.Update) {
			st.Update = stagedVer
		}
		if st.AvailableUpdate != "" && !familyupdate.Newer(st.AvailableUpdate, stagedVer) {
			st.AvailableUpdate = ""
			st.ManualTarget = false
		}
	}
	if now.UnixMilli() >= member.Permit.Until {
		return dirs.stopSlot(slotKey, login, "expired")
	}
	if login == "" || !member.Permit.matches(login, now.UnixMilli()) {
		return dirs.failSlot(slotKey, login, &saved, st, identityMissing, now)
	}
	if member.Scope.CLI && !member.Scope.Desktop && dirs.cliLogin() == "" {
		return dirs.failSlot(slotKey, login, &saved, st, identityMissing, now)
	}
	prevAudit := saved.Audit
	audit := runEnvAudit()
	saved.Audit = audit.diagnosticSummary()
	st.Audit = saved.Audit
	if audit.Blocked {
		skips := blockedAuditSkips(audit)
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
			return dirs.failSlot(slotKey, login, &saved, st, err, now)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		plan, policyErr := member.policyWithAudit(ctx, clientKind, version, proxyEnvBlocked.Error(), saved.Audit)
		if errors.Is(policyErr, denied) {
			return dirs.stopSlot(slotKey, login, "denied")
		}
		if policyErr == nil {
			saved.Interval = plan.IntervalSeconds
			st.Interval = plan.IntervalSeconds
			saved.ServerAutoUpgrade = normalizeServerAutoUpgrade(plan.AutoUpgrade)
			st.ServerAutoUpgrade = boolPtr(plan.autoUpgradeAllowed())
		}
		return dirs.failSlot(slotKey, login, &saved, st, proxyEnvBlocked, now)
	}
	if !force && saved.Version == version && saved.Next > now.UnixMilli() {
		st.State = saved.LastState
		if st.State == "" {
			st.State = "waiting"
		}
		return st
	}
	saved.Version = version
	ctx, cancel := context.WithTimeout(context.Background(), syncRunTimeout)
	defer cancel()
	if err := dirs.guard(member, login, now); err != nil {
		return dirs.failSlot(slotKey, login, &saved, st, err, now)
	}
	state := saved.LastState
	if saved.Update == "failed" {
		state = "update-failed"
	}
	plan, policyErr := member.policyWithAudit(ctx, clientKind, version, state, saved.Audit)
	if policyErr == nil {
		saved.Interval = plan.IntervalSeconds
		st.Interval = plan.IntervalSeconds
		serverAuto := plan.autoUpgradeAllowed()
		localAuto := dirs.localAutoUpgradeEnabled()
		saved.ServerAutoUpgrade = normalizeServerAutoUpgrade(plan.AutoUpgrade)
		st.ServerAutoUpgrade = boolPtr(serverAuto)
		st.AutoUpgrade = boolPtr(localAuto)
		stagedVer := dirs.engine().ActiveVersion()
		saved.Update = stagedVer
		saved.AvailableUpdate = ""
		saved.ManualTarget = false
		if (serverAuto || plan.ManualTarget) && localAuto {
			if plan.Update != nil && releasePublicKey != "" {
				if stagedVer == "" || familyupdate.Newer(plan.Update.Version, stagedVer) {
					if member.installUpdate(ctx, dirs.engine(), *plan.Update) == nil {
						saved.Update = plan.Update.Version
					} else if stagedVer == "" {
						saved.Update = "failed"
						if plan.ManualTarget {
							saved.AvailableUpdate = detectAvailableUpdate(plan, version, releasePublicKey)
							saved.ManualTarget = saved.AvailableUpdate != ""
						}
					} else if avail := detectAvailableUpdate(plan, version, releasePublicKey); familyupdate.Newer(avail, stagedVer) {
						saved.AvailableUpdate = avail
						saved.ManualTarget = plan.ManualTarget
					}
				}
			}
		} else {
			avail := detectAvailableUpdate(plan, version, releasePublicKey)
			if stagedVer == "" || familyupdate.Newer(avail, stagedVer) {
				saved.AvailableUpdate = avail
				saved.ManualTarget = plan.ManualTarget && saved.AvailableUpdate != ""
			}
		}
		st.Update = saved.Update
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
		if !plan.UploadAllowed {
			return dirs.failSlot(slotKey, login, &saved, st, readOnly, now)
		}
	}
	if member.Scope == (scope{}) {
		if errors.Is(policyErr, denied) {
			_, policyErr = member.report(ctx)
		}
		if policyErr != nil {
			return dirs.failSlot(slotKey, login, &saved, st, policyErr, now)
		}
		return dirs.failSlot(slotKey, login, &saved, st, readOnly, now)
	}
	reportBlockedAudit := func(curAudit envAuditResult) error {
		prev := saved.Audit
		saved.Audit = curAudit.diagnosticSummary()
		st.Audit = saved.Audit
		skips := blockedAuditSkips(curAudit)
		st.Skipped = skips
		saved.Skipped = skips
		if saved.LastState != proxyEnvBlocked.Error() || policyAuditChanged(prev, saved.Audit) {
			if err := dirs.guard(member, login, time.Now()); err != nil {
				return err
			}
			pCtx, pCancel := context.WithTimeout(ctx, 15*time.Second)
			defer pCancel()
			plan, policyErr := member.policyWithAudit(pCtx, clientKind, version, proxyEnvBlocked.Error(), saved.Audit)
			if errors.Is(policyErr, denied) {
				return denied
			}
			if policyErr == nil {
				saved.Interval = plan.IntervalSeconds
				st.Interval = plan.IntervalSeconds
				saved.ServerAutoUpgrade = normalizeServerAutoUpgrade(plan.AutoUpgrade)
				st.ServerAutoUpgrade = boolPtr(plan.autoUpgradeAllowed())
			}
		}
		return proxyEnvBlocked
	}
	verify := func() error {
		if curAudit := runEnvAudit(); curAudit.Blocked {
			return reportBlockedAudit(curAudit)
		}
		if err := dirs.guard(member, login, time.Now()); err != nil {
			return err
		}
		if err := member.check(ctx); err != nil {
			return err
		}
		if curAudit := runEnvAudit(); curAudit.Blocked {
			return reportBlockedAudit(curAudit)
		}
		return dirs.guard(member, login, time.Now())
	}
	if err := verify(); err != nil {
		return dirs.failSlot(slotKey, login, &saved, st, err, now)
	}
	expectedPendingBinding := member.localBinding(login)
	if saved.Pending != nil && saved.PendingBinding == expectedPendingBinding && saved.Pending.Basis == basis && saved.Pending.At >= member.Permit.From && now.UnixMilli()-saved.Pending.At < (24*time.Hour).Milliseconds() {
		pendingAt := saved.Pending.At
		if err := member.post(ctx, "/v1/usage", member.Upload, saved.Pending, nil); err != nil {
			if !errors.Is(err, rejected) {
				return dirs.failSlot(slotKey, login, &saved, st, err, now)
			}
			saved.Pending = nil
			saved.PendingBinding = ""
		} else {
			book := dirs.loadBookForSlot(member, slotKey)
			book.update(*saved.Pending)
			bookErr := dirs.saveBookForSlot(slotKey, book)
			saved.Pending = nil
			saved.PendingBinding = ""
			saved.Retry = 0
			st.Pending = false
			st.Retry = 0
			interval := saved.Interval
			if interval < 60 || interval > 3600 {
				interval = 300
			}
			if now.UnixMilli()-pendingAt >= int64(interval)*1000 {
				saved.Sent = time.Now().UnixMilli()
				st.Sent = saved.Sent
				if err := dirs.saveSlotState(slotKey, saved, false); err != nil && !isReadOnlyStorageGuardErr(err) {
					st.State = invalidStorage.Error()
					return st
				}
			} else {
				out := dirs.sentSlot(slotKey, &saved, st, time.Now())
				if bookErr != nil && !isReadOnlyStorageGuardErr(bookErr) && out.State == "sent" {
					out.State = invalidStorage.Error()
				}
				return out
			}
		}
	}
	saved.Pending = nil
	saved.PendingBinding = ""
	st.Pending = false
	quota, quotaErr := dirs.quotaWithErr(ctx, member, login)
	if quotaErr != nil && !isQuotaDiagnostic(quotaErr) {
		if errors.Is(quotaErr, proxyEnvBlocked) {
			if curAudit := runEnvAudit(); curAudit.Blocked {
				quotaErr = reportBlockedAudit(curAudit)
			}
		}
		return dirs.failSlot(slotKey, login, &saved, st, quotaErr, time.Now())
	}
	now = time.Now()
	var pools []reading
	var hasExpiredPool bool
	if quotaErr == nil {
		var readings []reading
		var parseExpired bool
		readings, parseExpired, quotaErr = parseUsageDetailed([]byte(quota.Raw), login, member.Permit, quota.At)
		if quotaErr == nil {
			var chooseExpired bool
			pools, chooseExpired = choosePoolsDetailed(readings, member.Permit, now.UnixMilli())
			hasExpiredPool = parseExpired || chooseExpired
			if len(pools) == 0 {
				quotaErr = quotaNoReset
				hasExpiredPool = false
			}
		}
	}
	if len(pools) == 0 {
		serverReport, repErr := member.report(ctx)
		if repErr == nil {
			now = time.Now()
			pools = serverFallbackPools(serverReport, member.Permit, now.UnixMilli())
		} else if errors.Is(repErr, denied) || errors.Is(repErr, integrityRejected) {
			return dirs.failSlot(slotKey, login, &saved, st, repErr, time.Now())
		}
	}
	if len(pools) == 0 {
		if quotaErr == nil {
			quotaErr = noQuota
		}
		return dirs.failSlot(slotKey, login, &saved, st, quotaErr, now)
	}
	book := dirs.loadBookForSlot(member, slotKey)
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
		if errors.Is(err, noEvidence) && len(skips) == 0 && ctx.Err() == nil && dirs.guard(member, login, time.Now()) == nil {
			_ = dirs.savePersonalSlotLocked(ctx, personalFile, slotKey, personal)
		}
		return dirs.failSlot(slotKey, login, &saved, st, err, now)
	}
	if err := verify(); err != nil {
		return dirs.failSlot(slotKey, login, &saved, st, err, now)
	}
	if ctx.Err() == nil {
		_ = dirs.persistDesktopProofsContext(ctx, login, liveCalls, now)
		if _, mergeErr := dirs.mergeAndPersistVerifiedCallsWithErr(ctx, login, liveCalls, rejectedIDs, usageFrom, now); mergeErr != nil {
			if errors.Is(mergeErr, errLockTimeout) {
				st.State = "busy"
				return st
			}
			return dirs.failSlot(slotKey, login, &saved, st, mergeErr, now)
		}
	}
	err = member.post(ctx, "/v1/usage", member.Upload, &report, nil)
	if err == nil || errors.Is(err, offline) {
		_ = dirs.savePersonalSlotLocked(ctx, personalFile, slotKey, personal)
	}
	if err != nil {
		if errors.Is(err, offline) {
			saved.Pending = &report
			saved.PendingBinding = member.localBinding(login)
		}
		return dirs.failSlot(slotKey, login, &saved, st, err, now)
	}
	book.update(report)
	bookErr := dirs.saveBookForSlot(slotKey, book)
	var out reportStatus
	if hasExpiredPool {
		out = dirs.partialQuotaSlot(slotKey, &saved, st, time.Now())
	} else {
		out = dirs.sentSlot(slotKey, &saved, st, time.Now())
	}
	if bookErr != nil && !isReadOnlyStorageGuardErr(bookErr) && out.State != invalidStorage.Error() {
		out.State = invalidStorage.Error()
	}
	return out
}

func (dirs paths) sentSlot(slotKey string, saved *stateData, st reportStatus, now time.Time) reportStatus {
	return dirs.completeSlot(slotKey, saved, st, now, "sent", 0)
}

func (dirs paths) partialQuotaSlot(slotKey string, saved *stateData, st reportStatus, now time.Time) reportStatus {
	return dirs.completeSlot(slotKey, saved, st, now, noQuota.Error(), time.Minute)
}

func (dirs paths) completeSlot(slotKey string, saved *stateData, st reportStatus, now time.Time, state string, nextDelay time.Duration) reportStatus {
	if saved.Interval < 60 || saved.Interval > 3600 {
		saved.Interval = 300
	}
	if nextDelay <= 0 {
		nextDelay = time.Duration(saved.Interval) * time.Second
	}
	saved.LastState = state
	saved.Sent = now.UnixMilli()
	saved.Next = now.Add(nextDelay).UnixMilli()
	saved.Retry = 0
	saved.Pending = nil
	saved.PendingBinding = ""
	st.State, st.Sent, st.Next, st.Retry, st.Pending, st.Audit = state, saved.Sent, saved.Next, 0, false, saved.Audit
	st.AutoUpgrade = boolPtr(dirs.localAutoUpgradeEnabled())
	st.ServerAutoUpgrade = boolPtr(saved.serverAutoUpgradeAllowed())
	if familyupdate.Newer(saved.AvailableUpdate, version) {
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
	} else {
		st.AvailableUpdate = ""
		st.ManualTarget = false
	}
	if err := dirs.saveSlotState(slotKey, *saved, false); err != nil && !isReadOnlyStorageGuardErr(err) {
		st.State = invalidStorage.Error()
	}
	return st
}

// manualUpgrade checks /v1/policy on explicit user action (e.g. clicking the
// panel's "检查更新 / 立即升级" button) and installs a verified signed release
// when one is provided, even if the local silent auto-upgrade switch is OFF.
func (dirs paths) manualUpgrade() reportStatus {
	st := reportStatus{State: "off", Version: version, AutoUpgrade: boolPtr(dirs.localAutoUpgradeEnabled())}
	unlock, err := dirs.lock()
	if err != nil {
		st = dirs.currentStatus()
		st.UpgradeResult = "busy"
		return st
	}
	defer unlock()
	dirs = dirs.withHeldLock(syncLockFile)
	now := time.Now()
	store, _, err := dirs.loadMemberships()
	if err != nil {
		if errors.Is(err, errLockTimeout) {
			st.State = "busy"
			st.UpgradeResult = "busy"
		} else if !errors.Is(err, os.ErrNotExist) {
			st.State = "storage"
			st.UpgradeResult = "storage"
		} else {
			st.UpgradeResult = "off"
		}
		return st
	}
	if len(store.Slots) == 0 {
		st.UpgradeResult = "off"
		return st
	}
	login := dirs.login()
	slotKey, slot, hasSlot := store.slotForLogin(login)
	if !hasSlot {
		st.State = identityMissing.Error()
		st.UpgradeResult = identityMissing.Error()
		return st
	}
	member := slot.Member
	canonicalKey := loginSlotKey(login)
	if slot.Legacy {
		canonicalKey = slotKey
	}
	st = dirs.slotStatus(slotKey, slot, slot.Legacy || len(store.Slots) == 1)
	if now.UnixMilli() >= member.Permit.Until {
		out := dirs.stopSlot(slotKey, login, "expired")
		out.UpgradeResult = "expired"
		return out
	}
	if login == "" || !member.Permit.matches(login, now.UnixMilli()) {
		st.State = identityMissing.Error()
		st.UpgradeResult = identityMissing.Error()
		return st
	}
	audit := runEnvAudit()
	if audit.Blocked {
		st.Audit = audit.diagnosticSummary()
		st.UpgradeResult = proxyEnvBlocked.Error()
		return st
	}
	allowLegacyState := slot.Legacy || len(store.Slots) == 1
	saved, _, loadErr := dirs.loadSlotState(canonicalKey, allowLegacyState)
	if loadErr != nil {
		if errors.Is(loadErr, errLockTimeout) {
			st.UpgradeResult = "busy"
		} else {
			st.UpgradeResult = "storage"
		}
		return st
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := dirs.guard(member, login, now); err != nil {
		st.State = err.Error()
		st.UpgradeResult = err.Error()
		return st
	}
	state := saved.LastState
	if saved.Update == "failed" {
		state = "update-failed"
	}
	plan, policyErr := member.policyForUpgrade(ctx, clientKind, version, state, audit.diagnosticSummary())
	if policyErr != nil {
		if errors.Is(policyErr, denied) {
			out := dirs.stopSlot(slotKey, login, "denied")
			out.UpgradeResult = "denied"
			return out
		}
		st.UpgradeResult = policyErr.Error()
		return st
	}
	saved.Interval = plan.IntervalSeconds
	saved.ServerAutoUpgrade = normalizeServerAutoUpgrade(plan.AutoUpgrade)
	st.Interval = plan.IntervalSeconds
	st.ServerAutoUpgrade = boolPtr(plan.autoUpgradeAllowed())
	st.AutoUpgrade = boolPtr(dirs.localAutoUpgradeEnabled())

	switch {
	case releasePublicKey == "":
		saved.AvailableUpdate = detectAvailableUpdate(plan, version, "")
		saved.ManualTarget = plan.ManualTarget && saved.AvailableUpdate != ""
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
		st.UpgradeResult = "unsigned"
	case plan.Update == nil:
		saved.AvailableUpdate = detectAvailableUpdate(plan, version, releasePublicKey)
		saved.ManualTarget = plan.ManualTarget && saved.AvailableUpdate != ""
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
		if !plan.autoUpgradeAllowed() {
			st.UpgradeResult = "server-disabled"
		} else {
			st.UpgradeResult = "up-to-date"
		}
	case !familyupdate.Newer(plan.Update.Version, version):
		saved.AvailableUpdate = ""
		saved.ManualTarget = false
		st.AvailableUpdate = ""
		st.ManualTarget = false
		st.UpgradeResult = "up-to-date"
	default:
		if err := member.installUpdate(ctx, dirs.engine(), *plan.Update); err == nil {
			saved.Update = plan.Update.Version
			saved.AvailableUpdate = ""
			saved.ManualTarget = false
			st.Update = saved.Update
			st.AvailableUpdate = ""
			st.ManualTarget = false
			st.UpgradeResult = "installed"
		} else {
			saved.Update = "failed"
			saved.AvailableUpdate = detectAvailableUpdate(plan, version, releasePublicKey)
			saved.ManualTarget = plan.ManualTarget && saved.AvailableUpdate != ""
			st.Update = "failed"
			st.AvailableUpdate = saved.AvailableUpdate
			st.ManualTarget = saved.ManualTarget
			st.UpgradeResult = "failed"
		}
	}
	if err := dirs.saveSlotState(canonicalKey, saved, false); err != nil && !isReadOnlyStorageGuardErr(err) {
		st.State = invalidStorage.Error()
		if st.UpgradeResult != "installed" {
			st.UpgradeResult = invalidStorage.Error()
		}
	}
	return st
}

func (dirs paths) fail(saved *stateData, st reportStatus, err error, now time.Time) reportStatus {
	login := dirs.login()
	slotKey := loginSlotKey(login)
	if slotKey == "" {
		if store, _, loadErr := dirs.loadMemberships(); loadErr == nil && len(store.Slots) == 1 {
			for k := range store.Slots {
				slotKey = k
			}
		}
	}
	if slotKey == "" {
		slotKey = digest("default-slot")
	}
	return dirs.failSlot(slotKey, login, saved, st, err, now)
}

func (dirs paths) failSlot(slotKey, login string, saved *stateData, st reportStatus, err error, now time.Time) reportStatus {
	st.Pending = saved.Pending != nil
	switch {
	case errors.Is(err, offline):
		retry := time.Duration(saved.Retry) * time.Millisecond
		retry = min(5*time.Minute, max(15*time.Second, retry*2))
		saved.Retry = int64(retry / time.Millisecond)
		saved.Next = now.Add(retry).UnixMilli()
		st.State = "offline"
	case errors.Is(err, denied):
		return dirs.stopSlot(slotKey, login, "denied")
	case errors.Is(err, readOnly):
		saved.Pending, saved.PendingBinding, saved.Retry = nil, "", 0
		if saved.Interval < 60 || saved.Interval > 3600 {
			saved.Interval = 300
		}
		saved.Next = now.Add(time.Duration(saved.Interval) * time.Second).UnixMilli()
		st.State, st.Pending = readOnly.Error(), false
	case errors.Is(err, rejected):
		saved.Pending, saved.PendingBinding, saved.Retry = nil, "", 0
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
	st.AutoUpgrade = boolPtr(dirs.localAutoUpgradeEnabled())
	st.ServerAutoUpgrade = boolPtr(saved.serverAutoUpgradeAllowed())
	if familyupdate.Newer(saved.AvailableUpdate, version) {
		st.AvailableUpdate = saved.AvailableUpdate
		st.ManualTarget = saved.ManualTarget
	} else {
		st.AvailableUpdate = ""
		st.ManualTarget = false
	}
	if saveErr := dirs.saveSlotState(slotKey, *saved, false); saveErr != nil && !isReadOnlyStorageGuardErr(saveErr) {
		if !errors.Is(err, offline) {
			st.State = invalidStorage.Error()
		}
	}
	return st
}

// due reports whether a sync is scheduled now for the currently signed-in account.
func (dirs paths) due(now time.Time) bool {
	store, _, err := dirs.loadMemberships()
	if err != nil || len(store.Slots) == 0 {
		return false
	}
	login := dirs.login()
	slotKey, slot, ok := store.slotForLogin(login)
	if !ok {
		return false
	}
	saved, _, err := dirs.loadSlotState(slotKey, slot.Legacy || len(store.Slots) == 1)
	if err != nil {
		return false
	}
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
	slotKey := loginSlotKey(login)
	binding := member.localBinding(login)
	var store quotaStore
	var legacy *quotaCache
	var migrated bool
	var err error
	if unlock, lockErr := dirs.lockShared(ctx, quotaLockFile, lockTimeout); lockErr == nil {
		store, legacy, migrated, err = dirs.loadQuotaStore()
		unlock()
	} else {
		return quotaCache{}, false
	}
	if err != nil {
		return quotaCache{}, false
	}
	var cached quotaCache
	found := false
	if slotKey != "" {
		if c, ok := store.Slots[slotKey]; ok {
			cached, found = c, true
		}
	}
	schemaMigrated := false
	legacyKey := legacyQuotaSlotKey(binding)
	if !found && legacyKey != "" {
		if c, ok := store.Slots[legacyKey]; ok && c.Binding == binding {
			cached, found, schemaMigrated = c, true, true
		}
	}
	if !found && legacy != nil && legacy.Binding == binding {
		cached, found, schemaMigrated = *legacy, true, true
	}
	if found && cached.Binding == binding && cached.Raw != "" {
		if age := time.Now().UnixMilli() - cached.At; cached.At >= member.Permit.From && age >= 0 && age <= maxAge.Milliseconds() {
			if (migrated || schemaMigrated) && slotKey != "" {
				if unlock, lockErr := dirs.lockExclusive(ctx, quotaLockFile, lockTimeout); lockErr == nil {
					qDirs := dirs.withHeldLock(quotaLockFile)
					s, freshLegacy, stillPlaintext, freshErr := qDirs.loadQuotaStore()
					if freshErr == nil {
						if s.Slots == nil {
							s.Slots = map[string]quotaCache{}
						}
						var legacyEntry quotaCache
						hasLegacyEntry := false
						if legacyKey != "" {
							if c, ok := s.Slots[legacyKey]; ok && c.Binding == binding && c.Raw != "" {
								legacyEntry, hasLegacyEntry = c, true
							}
						}
						if stillPlaintext {
							freshCached := cached
							if c, ok := s.Slots[slotKey]; ok && c.Binding == binding && c.Raw != "" {
								freshCached = c
							} else if hasLegacyEntry {
								freshCached = legacyEntry
							} else if freshLegacy != nil && freshLegacy.Binding == binding && freshLegacy.Raw != "" {
								freshCached = *freshLegacy
							}
							s.Slots[slotKey] = freshCached
							if legacyKey != "" && legacyKey != slotKey {
								delete(s.Slots, legacyKey)
							}
							s.Schema = multiSlotVersion
							_ = qDirs.migrateLegacyStorage(quotaCacheFile, s)
							cached = freshCached
						} else if schemaMigrated {
							if c, ok := s.Slots[slotKey]; ok && c.Binding == binding && c.Raw != "" {
								if legacyKey != "" && legacyKey != slotKey {
									if _, ok := s.Slots[legacyKey]; ok {
										delete(s.Slots, legacyKey)
										_ = qDirs.saveQuotaStore(s)
									}
								}
								cached = c
							} else if hasLegacyEntry {
								s.Slots[slotKey] = legacyEntry
								if legacyKey != slotKey {
									delete(s.Slots, legacyKey)
								}
								_ = qDirs.saveQuotaStore(s)
								cached = legacyEntry
							} else if freshLegacy != nil && freshLegacy.Binding == binding && freshLegacy.Raw != "" {
								s.Slots[slotKey] = *freshLegacy
								_ = qDirs.saveQuotaStore(s)
								cached = *freshLegacy
							}
						}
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
	if runEnvAudit().Blocked {
		return quotaCache{}, proxyEnvBlocked
	}
	if cached, ok := dirs.readCachedQuotaContext(ctx, member, login, quotaCacheTTL, min(timeout, stateLockTimeout)); ok &&
		!cachedQuotaHasExpiredPool([]byte(cached.Raw), login, member.Permit, cached.At, time.Now().UnixMilli()) {
		return cached, nil
	}
	if runEnvAudit().Blocked {
		return quotaCache{}, proxyEnvBlocked
	}
	// Never hold quota.lock while invoking external agy.exe subprocess.
	// Real `agy usage` output omits email, so verify keyring login consistency
	// before and after invoking the CLI to prevent cross-account attribution.
	normalizedLogin := normalize(login)
	if normalizedLogin == "" || normalize(dirs.login()) != normalizedLogin {
		return quotaCache{}, identityMissing
	}
	slotKey := loginSlotKey(login)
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
	if runEnvAudit().Blocked {
		return quotaCache{}, proxyEnvBlocked
	}
	if normalize(dirs.login()) != normalizedLogin {
		return quotaCache{}, identityMissing
	}
	cached := quotaCache{At: time.Now().UnixMilli(), Raw: string(raw), Binding: binding}
	if unlock, lockErr := dirs.lockExclusive(ctx, quotaLockFile, stateLockTimeout); lockErr == nil {
		defer unlock()
		qDirs := dirs.withHeldLock(quotaLockFile)
		if runEnvAudit().Blocked {
			return quotaCache{}, proxyEnvBlocked
		}
		if guardErr := qDirs.guard(member, login, time.Now()); guardErr != nil {
			return quotaCache{}, guardErr
		}
		store, legacy, _, loadErr := qDirs.loadQuotaStore()
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return cached, nil
			}
			store = quotaStore{Schema: multiSlotVersion, Slots: map[string]quotaCache{}}
		}
		if store.Slots == nil {
			store.Slots = map[string]quotaCache{}
		}
		if legacy != nil && legacy.Binding != "" && legacy.Binding != binding {
			if legacyKey := legacyQuotaSlotKey(legacy.Binding); legacyKey != "" {
				if _, exists := store.Slots[legacyKey]; !exists {
					store.Slots[legacyKey] = *legacy
				}
			}
		}
		if slotKey != "" {
			store.Slots[slotKey] = cached
			if legacyKey := legacyQuotaSlotKey(binding); legacyKey != "" && legacyKey != slotKey {
				delete(store.Slots, legacyKey)
			}
		}
		_ = qDirs.saveQuotaStore(store)
		return cached, nil
	}
	if runEnvAudit().Blocked {
		return quotaCache{}, proxyEnvBlocked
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

func blockedAuditSkips(audit envAuditResult) map[string]int {
	skips := map[string]int{proxyEnvBlocked.Error(): 1}
	if len(audit.EndpointVars) > 0 {
		skips["env-endpoint-override"] = len(audit.EndpointVars)
	}
	if len(audit.TLSDisableVars) > 0 {
		skips["env-tls-disable"] = len(audit.TLSDisableVars)
	}
	if len(audit.HostsHijacks) > 0 {
		skips["hosts-hijack"] = len(audit.HostsHijacks)
	}
	return skips
}

func usageEnvDenylist() map[string]bool {
	deniedVars := make(map[string]bool, len(agyEnvSignIns)+len(endpointOverrideEnvVars)+len(customCAEnvVars)+len(tlsDisableEnvVars))
	for _, list := range [][]string{agyEnvSignIns, endpointOverrideEnvVars, customCAEnvVars, tlsDisableEnvVars} {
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
