package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const multiSlotVersion = 2

// membershipSlot holds one account's family membership credentials indexed by
// sha256(lower(login)) (or a deterministic legacy key until the account login
// is next observed). No raw email addresses are ever stored in slot keys or
// metadata fields.
type membershipSlot struct {
	Binding             string     `json:"binding"`
	Legacy              bool       `json:"legacy,omitempty"`
	AnchorBinding       string     `json:"anchorBinding,omitempty"`
	VerifiedBinding     string     `json:"verifiedBinding,omitempty"`
	LocalBinding        string     `json:"localBinding,omitempty"`
	LegacyLocalBindings []string   `json:"legacyLocalBindings,omitempty"`
	Member              membership `json:"member"`
}

const maxLegacyLocalBindings = 8

func (slot *membershipSlot) addLegacyLocalBinding(binding string) {
	if binding == "" || binding == slot.LocalBinding {
		return
	}
	if slices.Contains(slot.LegacyLocalBindings, binding) {
		return
	}
	slot.LegacyLocalBindings = append(slot.LegacyLocalBindings, binding)
	if len(slot.LegacyLocalBindings) > maxLegacyLocalBindings {
		slot.LegacyLocalBindings = slot.LegacyLocalBindings[len(slot.LegacyLocalBindings)-maxLegacyLocalBindings:]
	}
}

func (slot membershipSlot) matchesLogin(login string) bool {
	n := normalize(login)
	if n == "" {
		return false
	}
	if !slot.Legacy && slot.Binding == digest(n) {
		return true
	}
	return slot.Member.Permit.matchesIdentity(n)
}

func (slot membershipSlot) isUnidentifiedLegacy() bool {
	return slot.Legacy && (slot.Member.Permit.Salt == "" || slot.Member.Permit.Code == "")
}

type membershipStore struct {
	Version int                       `json:"version,omitempty"`
	Slots   map[string]membershipSlot `json:"slots,omitempty"`
}

// membershipFile supports strict decoding of both v2 multi-slot membership.dat
// and legacy v1 single-slot membership.dat without losing unknown-field checks.
type membershipFile struct {
	Version int                       `json:"version,omitempty"`
	Slots   map[string]membershipSlot `json:"slots,omitempty"`

	// Legacy v1 single-slot membership fields.
	Permit      *permit `json:"permit,omitempty"`
	Upload      string  `json:"upload,omitempty"`
	Server      string  `json:"Server,omitempty"`
	Cert        string  `json:"Cert,omitempty"`
	Scope       *scope  `json:"Scope,omitempty"`
	SessionSalt string  `json:"sessionSalt,omitempty"`
}

func legacyMembershipSlotKey(member membership) string {
	return digest("legacy-membership-slot\x00" + member.Upload + "\x00" + member.Permit.Salt + "\x00" + member.Permit.Code)
}

func (mf membershipFile) toStore() (membershipStore, bool, bool) {
	if mf.Version == multiSlotVersion {
		if mf.Permit != nil || mf.Upload != "" || mf.Server != "" || mf.Cert != "" || mf.Scope != nil || mf.SessionSalt != "" {
			return membershipStore{}, false, false
		}
		slots := make(map[string]membershipSlot, len(mf.Slots))
		for k, slot := range mf.Slots {
			if !isHex(k, 64) {
				return membershipStore{}, false, false
			}
			if slot.Binding == "" {
				slot.Binding = k
			}
			if slot.Binding != k {
				return membershipStore{}, false, false
			}
			slots[k] = slot
		}
		return membershipStore{Version: multiSlotVersion, Slots: slots}, false, true
	}
	if mf.Version != 0 || mf.Slots != nil {
		return membershipStore{}, false, false
	}
	var legacy membership
	if mf.Permit != nil {
		legacy.Permit = *mf.Permit
	}
	legacy.Upload = mf.Upload
	legacy.Server = mf.Server
	legacy.Cert = mf.Cert
	if mf.Scope != nil {
		legacy.Scope = *mf.Scope
	}
	legacy.SessionSalt = mf.SessionSalt
	if legacy == (membership{}) {
		return membershipStore{}, false, false
	}
	key := legacyMembershipSlotKey(legacy)
	return membershipStore{
		Version: multiSlotVersion,
		Slots: map[string]membershipSlot{
			key: {
				Binding: key,
				Legacy:  true,
				Member:  legacy,
			},
		},
	}, true, true
}

func (store membershipStore) sortedKeys() []string {
	keys := make([]string, 0, len(store.Slots))
	for k := range store.Slots {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (store membershipStore) slotForLogin(login string) (string, membershipSlot, bool) {
	key := loginSlotKey(login)
	if key == "" {
		return "", membershipSlot{}, false
	}
	if slot, ok := store.Slots[key]; ok && !slot.Legacy {
		return key, slot, true
	}
	for _, k := range store.sortedKeys() {
		slot := store.Slots[k]
		if slot.matchesLogin(login) {
			return k, slot, true
		}
	}
	return "", membershipSlot{}, false
}

func (store membershipStore) slotForTarget(target string) (string, membershipSlot, bool) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", membershipSlot{}, false
	}
	lower := strings.ToLower(trimmed)
	if isHex(lower, 64) {
		if slot, ok := store.Slots[lower]; ok {
			return lower, slot, true
		}
	}
	return store.slotForLogin(trimmed)
}

func (store membershipStore) hasUnidentifiedLegacySlot() bool {
	for _, slot := range store.Slots {
		if slot.isUnidentifiedLegacy() {
			return true
		}
	}
	return false
}

func (dirs paths) loadMemberships() (membershipStore, bool, error) {
	var mf membershipFile
	if err := dirs.load(authorizationFile, &mf); err != nil {
		return membershipStore{}, false, err
	}
	store, migrated, ok := mf.toStore()
	if !ok {
		return membershipStore{}, false, invalidStorage
	}
	if !migrated {
		return store, false, nil
	}
	// Single-slot v1 membership.dat is kept v1-compatible on disk so a still-running
	// pre-upgrade v0.4.21 MCP process can continue decoding it. Full v2 slot metadata
	// (canonical slot key, anchor/verified/local bindings) lives alongside it in
	// membership-slots.dat when migrated.
	var sf membershipFile
	err := dirs.load(membershipSlotsFile, &sf)
	if errors.Is(err, os.ErrNotExist) {
		return store, true, nil
	}
	if err != nil {
		return membershipStore{}, false, err
	}
	slotsStore, slotsMigrated, ok := sf.toStore()
	if !ok || slotsMigrated || len(slotsStore.Slots) != 1 {
		return membershipStore{}, false, invalidStorage
	}
	var legacyMember membership
	for _, s := range store.Slots {
		legacyMember = s.Member
		break
	}
	for k, slot := range slotsStore.Slots {
		if !slot.Member.sameAuthorization(legacyMember) {
			// membership.dat was legitimately replaced by a different authenticated
			// v1 authorization (e.g., an older process re-joined); treat it as a fresh
			// legacy migration so syncRun reconciles membership-slots.dat cleanly.
			return store, true, nil
		}
		if legacyMember.SessionSalt != "" && slot.Member.SessionSalt != legacyMember.SessionSalt {
			slot.Member.SessionSalt = legacyMember.SessionSalt
			slotsStore.Slots[k] = slot
		}
	}
	return slotsStore, false, nil
}

func (dirs paths) saveMemberships(store membershipStore) error {
	if err := dirs.guardWrite(authorizationFile); err != nil {
		return err
	}
	if err := dirs.guardWrite(membershipSlotsFile); err != nil {
		return err
	}
	if len(store.Slots) == 0 {
		errAuth := removeFileWithRetry(filepath.Join(dirs.data, authorizationFile))
		errSlots := removeFileWithRetry(filepath.Join(dirs.data, membershipSlotsFile))
		if errAuth != nil {
			return errAuth
		}
		return errSlots
	}
	mf := membershipFile{
		Version: multiSlotVersion,
		Slots:   store.Slots,
	}
	if len(store.Slots) == 1 {
		var sole membership
		for _, slot := range store.Slots {
			sole = slot.Member
			break
		}
		// Persist canonical v2 slot metadata to the sidecar file first, then keep
		// membership.dat strictly v1-compatible (no unknown fields for v0.4.21).
		if err := dirs.save(membershipSlotsFile, mf); err != nil {
			return err
		}
		return dirs.save(authorizationFile, sole)
	}
	// Multi-account (>=2 slots): persist v2 to both files so older single-slot
	// binaries fail closed instead of guessing an account.
	if err := dirs.save(membershipSlotsFile, mf); err != nil {
		return err
	}
	return dirs.save(authorizationFile, mf)
}

func (dirs paths) hasAnyMembership() bool {
	store, _, err := dirs.loadMemberships()
	return err == nil && len(store.Slots) > 0
}

// --- Multi-slot state.dat ---

// Note: legacy v1 stateData has JSON key `"version"` as string, whereas v2
// stateStore uses `"schema": 2` so JSON keys never collide!
type stateStore struct {
	Schema int                  `json:"schema"`
	Slots  map[string]stateData `json:"slots,omitempty"`
	Legacy *stateData           `json:"legacy,omitempty"`
}

func (dirs paths) loadStateStore() (stateStore, bool, error) {
	var v2 stateStore
	if err := dirs.load(stateFile, &v2); err == nil && v2.Schema == multiSlotVersion {
		if v2.Slots == nil {
			v2.Slots = map[string]stateData{}
		}
		return v2, false, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return stateStore{Schema: multiSlotVersion, Slots: map[string]stateData{}}, false, os.ErrNotExist
	} else if errors.Is(err, errNewerSchema) {
		return stateStore{}, false, errNewerSchema
	}
	var legacy stateData
	if err := dirs.load(stateFile, &legacy); err != nil {
		return stateStore{}, false, err
	}
	return stateStore{
		Schema: multiSlotVersion,
		Slots:  map[string]stateData{},
		Legacy: &legacy,
	}, true, nil
}

func (dirs paths) saveStateStore(store stateStore) error {
	if err := dirs.guardWrite(stateFile); err != nil {
		return err
	}
	if len(store.Slots) == 0 && store.Legacy == nil {
		return removeFileWithRetry(filepath.Join(dirs.data, stateFile))
	}
	store.Schema = multiSlotVersion
	return dirs.save(stateFile, store)
}

func (dirs paths) loadSlotState(slotKey string, allowLegacy bool) (stateData, bool, error) {
	store, migrated, err := dirs.loadStateStore()
	if errors.Is(err, os.ErrNotExist) {
		return stateData{}, false, nil
	}
	if err != nil {
		return stateData{}, false, err
	}
	if saved, ok := store.Slots[slotKey]; ok {
		return saved, migrated, nil
	}
	if allowLegacy && store.Legacy != nil {
		return *store.Legacy, true, nil
	}
	return stateData{}, migrated, nil
}

func (dirs paths) saveSlotState(slotKey string, saved stateData, consumeLegacy bool) error {
	if err := dirs.guardWrite(stateFile); err != nil {
		return err
	}
	store, _, err := dirs.loadStateStore()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		store = stateStore{Schema: multiSlotVersion, Slots: map[string]stateData{}}
	}
	if store.Slots == nil {
		store.Slots = map[string]stateData{}
	}
	store.Slots[slotKey] = saved
	if consumeLegacy {
		store.Legacy = nil
	}
	return dirs.saveStateStore(store)
}

func (dirs paths) deleteSlotState(slotKey string, clearLegacy bool) error {
	store, _, err := dirs.loadStateStore()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	changed := false
	if _, ok := store.Slots[slotKey]; ok {
		delete(store.Slots, slotKey)
		changed = true
	}
	if clearLegacy && store.Legacy != nil {
		store.Legacy = nil
		changed = true
	}
	if changed {
		return dirs.saveStateStore(store)
	}
	return nil
}

// --- Multi-slot history.json ---

type historyStore struct {
	Schema int                  `json:"schema"`
	Slots  map[string]*bookFile `json:"slots,omitempty"`
}

func (dirs paths) loadHistoryStore() (historyStore, *bookFile, bool, error) {
	var v2 historyStore
	migrated, err := dirs.loadMigrating(historyFile, &v2)
	if errors.Is(err, errNewerSchema) || (err == nil && v2.Schema > multiSlotVersion) {
		return historyStore{}, nil, false, errNewerSchema
	}
	if err == nil && v2.Schema == multiSlotVersion {
		if v2.Slots == nil {
			v2.Slots = map[string]*bookFile{}
		}
		return v2, nil, migrated, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return historyStore{Schema: multiSlotVersion, Slots: map[string]*bookFile{}}, nil, false, os.ErrNotExist
	}
	var legacy bookFile
	migrated, err = dirs.loadMigrating(historyFile, &legacy)
	if err != nil {
		return historyStore{}, nil, false, err
	}
	return historyStore{Schema: multiSlotVersion, Slots: map[string]*bookFile{}}, &legacy, migrated, nil
}

func (dirs paths) saveHistoryStore(store historyStore) error {
	if err := dirs.guardWrite(historyFile); err != nil {
		return err
	}
	if len(store.Slots) == 0 {
		_ = removeFileWithRetry(filepath.Join(dirs.data, historyFile))
		return nil
	}
	store.Schema = multiSlotVersion
	return dirs.save(historyFile, store)
}

func (dirs paths) deleteBookForSlot(slotKey, uploadDigest string) {
	store, legacy, _, err := dirs.loadHistoryStore()
	if err != nil {
		return
	}
	changed := false
	if _, ok := store.Slots[slotKey]; ok {
		delete(store.Slots, slotKey)
		changed = true
	}
	if uploadDigest != "" {
		if _, ok := store.Slots[uploadDigest]; ok {
			delete(store.Slots, uploadDigest)
			changed = true
		}
	}
	if legacy != nil {
		if uploadDigest != "" && legacy.Binding == uploadDigest {
			_ = removeFileWithRetry(filepath.Join(dirs.data, historyFile))
			return
		}
		return
	}
	if changed {
		_ = dirs.saveHistoryStore(store)
	}
}

// --- Multi-slot quota.json ---

type quotaStore struct {
	Schema int                   `json:"schema"`
	Slots  map[string]quotaCache `json:"slots,omitempty"`
}

func (dirs paths) loadQuotaStore() (quotaStore, *quotaCache, bool, error) {
	var v2 quotaStore
	migrated, err := dirs.loadMigrating(quotaCacheFile, &v2)
	if errors.Is(err, errNewerSchema) || (err == nil && v2.Schema > multiSlotVersion) {
		return quotaStore{}, nil, false, errNewerSchema
	}
	if err == nil && v2.Schema == multiSlotVersion {
		if v2.Slots == nil {
			v2.Slots = map[string]quotaCache{}
		}
		return v2, nil, migrated, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return quotaStore{Schema: multiSlotVersion, Slots: map[string]quotaCache{}}, nil, false, os.ErrNotExist
	}
	var legacy quotaCache
	migrated, err = dirs.loadMigrating(quotaCacheFile, &legacy)
	if err != nil {
		return quotaStore{}, nil, false, err
	}
	return quotaStore{Schema: multiSlotVersion, Slots: map[string]quotaCache{}}, &legacy, migrated, nil
}

func (dirs paths) saveQuotaStore(store quotaStore) error {
	if err := dirs.guardWrite(quotaCacheFile); err != nil {
		return err
	}
	if len(store.Slots) == 0 {
		_ = removeFileWithRetry(filepath.Join(dirs.data, quotaCacheFile))
		return nil
	}
	store.Schema = multiSlotVersion
	return dirs.save(quotaCacheFile, store)
}

func legacyQuotaSlotKey(binding string) string {
	if binding == "" {
		return ""
	}
	return digest("legacy-quota\x00" + binding)
}

func legacyPersonalSlotKey(binding string) string {
	if binding == "" {
		return ""
	}
	return digest("legacy-personal\x00" + binding)
}

func (dirs paths) deleteSlotQuota(slotKey string, localBindings ...string) {
	store, legacy, _, err := dirs.loadQuotaStore()
	if err != nil {
		return
	}
	changed := false
	if _, ok := store.Slots[slotKey]; ok {
		delete(store.Slots, slotKey)
		changed = true
	}
	for _, localBinding := range localBindings {
		legacyKey := legacyQuotaSlotKey(localBinding)
		if legacyKey == "" {
			continue
		}
		if _, ok := store.Slots[legacyKey]; ok {
			delete(store.Slots, legacyKey)
			changed = true
		}
	}
	if legacy != nil {
		for _, localBinding := range localBindings {
			if localBinding != "" && legacy.Binding == localBinding {
				_ = removeFileWithRetry(filepath.Join(dirs.data, quotaCacheFile))
				break
			}
		}
		return
	}
	if changed {
		_ = dirs.saveQuotaStore(store)
	}
}

// --- Multi-slot personal.dat & personal-view.dat ---

type personalStore struct {
	Schema int                      `json:"schema"`
	Slots  map[string]personalCache `json:"slots,omitempty"`
}

func (dirs paths) loadPersonalStore(file string) (personalStore, *personalCache, error) {
	var v2 personalStore
	if err := dirs.load(file, &v2); err == nil && v2.Schema == multiSlotVersion {
		if v2.Slots == nil {
			v2.Slots = map[string]personalCache{}
		}
		return v2, nil, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return personalStore{Schema: multiSlotVersion, Slots: map[string]personalCache{}}, nil, os.ErrNotExist
	} else if errors.Is(err, errNewerSchema) {
		return personalStore{}, nil, errNewerSchema
	}
	var legacy personalCache
	if err := dirs.load(file, &legacy); err != nil {
		return personalStore{}, nil, err
	}
	return personalStore{Schema: multiSlotVersion, Slots: map[string]personalCache{}}, &legacy, nil
}

func (dirs paths) loadPersonalStoreMigrating(file string) (personalStore, *personalCache, bool, error) {
	var v2 personalStore
	migrated, err := dirs.loadMigrating(file, &v2)
	if errors.Is(err, errNewerSchema) || (err == nil && v2.Schema > multiSlotVersion && (!migrated || v2.Slots != nil)) {
		return personalStore{}, nil, false, errNewerSchema
	}
	// When migrated is true (legacy plaintext decoded via decodeLegacyJSON), a
	// legacy single-slot personal-view.dat also carries schema == 2 (personalViewSchema)
	// without a "slots" field; require v2.Slots != nil for plaintext v2 stores so
	// legacy single-slot caches fall through to personalCache decoding.
	if err == nil && v2.Schema == multiSlotVersion && (!migrated || v2.Slots != nil) {
		if v2.Slots == nil {
			v2.Slots = map[string]personalCache{}
		}
		return v2, nil, migrated, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return personalStore{Schema: multiSlotVersion, Slots: map[string]personalCache{}}, nil, false, os.ErrNotExist
	}
	var legacy personalCache
	migrated, err = dirs.loadMigrating(file, &legacy)
	if err != nil {
		return personalStore{}, nil, false, err
	}
	return personalStore{Schema: multiSlotVersion, Slots: map[string]personalCache{}}, &legacy, migrated, nil
}

func selectPersonalSlot(store personalStore, legacy *personalCache, slotKey, expectedBinding string) (personalCache, bool, error) {
	if cached, ok := store.Slots[slotKey]; ok {
		return cached, false, nil
	}
	if legacyKey := legacyPersonalSlotKey(expectedBinding); legacyKey != "" {
		if cached, ok := store.Slots[legacyKey]; ok && cached.Binding == expectedBinding {
			return cached, true, nil
		}
	}
	if legacy != nil && expectedBinding != "" && legacy.Binding == expectedBinding {
		return *legacy, true, nil
	}
	return personalCache{}, false, os.ErrNotExist
}

// loadPersonalSlotSafe reads a personal cache slot under a shared personal-view.lock
// without performing any disk writes. Only when a legacy plaintext file is detected
// does it release the shared lock, upgrade to an exclusive personal-view.lock,
// re-verify under the exclusive lock, and run one-shot legacy storage migration.
func (dirs paths) loadPersonalSlotSafe(ctx context.Context, file, slotKey, expectedBinding string) (personalCache, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	unlock, err := dirs.lockShared(ctx, personalViewLockFile, stateLockTimeout)
	if err != nil {
		return personalCache{}, false, err
	}
	store, legacy, plaintextMigrated, loadErr := dirs.loadPersonalStoreMigrating(file)
	unlock()
	if loadErr != nil {
		return personalCache{}, false, loadErr
	}
	cached, fromLegacy, slotErr := selectPersonalSlot(store, legacy, slotKey, expectedBinding)
	if plaintextMigrated {
		if exUnlock, exErr := dirs.lockExclusive(ctx, personalViewLockFile, stateLockTimeout); exErr == nil {
			pDirs := dirs.withHeldLock(personalViewLockFile)
			freshStore, freshLegacy, stillPlaintext, freshErr := pDirs.loadPersonalStoreMigrating(file)
			if freshErr == nil {
				if stillPlaintext {
					var primaryValue any
					if freshLegacy != nil {
						primaryValue = *freshLegacy
					} else {
						primaryValue = freshStore
					}
					_ = pDirs.migrateLegacyStorage(file, primaryValue)
				}
				cached, fromLegacy, slotErr = selectPersonalSlot(freshStore, freshLegacy, slotKey, expectedBinding)
			} else if errors.Is(freshErr, os.ErrNotExist) {
				cached, fromLegacy, slotErr = personalCache{}, false, os.ErrNotExist
			}
			exUnlock()
		}
	}
	return cached, fromLegacy, slotErr
}

func (dirs paths) loadPersonalSlot(file, slotKey, expectedBinding string) (personalCache, bool, error) {
	store, legacy, err := dirs.loadPersonalStore(file)
	if err != nil {
		return personalCache{}, false, err
	}
	return selectPersonalSlot(store, legacy, slotKey, expectedBinding)
}

func (dirs paths) savePersonalSlotLocked(ctx context.Context, file, slotKey string, cache personalCache) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	unlock, err := dirs.lockExclusive(ctx, personalViewLockFile, stateLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	return dirs.withHeldLock(personalViewLockFile).savePersonalSlot(file, slotKey, cache)
}

func (dirs paths) savePersonalSlot(file, slotKey string, cache personalCache) error {
	if err := dirs.guardWrite(file); err != nil {
		return err
	}
	store, legacy, err := dirs.loadPersonalStore(file)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		store = personalStore{Schema: multiSlotVersion, Slots: map[string]personalCache{}}
	}
	if store.Slots == nil {
		store.Slots = map[string]personalCache{}
	}
	// Preserve a foreign legacy entry under its own binding key if we don't know its slotKey yet.
	if legacy != nil && legacy.Binding != "" && legacy.Binding != cache.Binding {
		if legacyKey := legacyPersonalSlotKey(legacy.Binding); legacyKey != "" {
			if _, exists := store.Slots[legacyKey]; !exists {
				store.Slots[legacyKey] = *legacy
			}
		}
	}
	store.Slots[slotKey] = cache
	if legacyKey := legacyPersonalSlotKey(cache.Binding); legacyKey != "" && legacyKey != slotKey {
		delete(store.Slots, legacyKey)
	}
	store.Schema = multiSlotVersion
	return dirs.save(file, store)
}

func (dirs paths) deletePersonalSlot(file, slotKey string, localBindings ...string) error {
	if err := dirs.guardWrite(file); err != nil {
		return err
	}
	store, legacy, err := dirs.loadPersonalStore(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	changed := false
	if _, ok := store.Slots[slotKey]; ok {
		delete(store.Slots, slotKey)
		changed = true
	}
	for _, localBinding := range localBindings {
		legacyKey := legacyPersonalSlotKey(localBinding)
		if legacyKey == "" {
			continue
		}
		if _, ok := store.Slots[legacyKey]; ok {
			delete(store.Slots, legacyKey)
			changed = true
		}
	}
	if legacy != nil {
		for _, localBinding := range localBindings {
			if localBinding != "" && legacy.Binding == localBinding {
				return removeFileWithRetry(filepath.Join(dirs.data, file))
			}
		}
		return nil
	}
	if changed {
		if len(store.Slots) == 0 {
			return removeFileWithRetry(filepath.Join(dirs.data, file))
		}
		store.Schema = multiSlotVersion
		return dirs.save(file, store)
	}
	return nil
}

// inspectProtectedEnvelope validates that plain is a single JSON object and
// inspects its top-level schema/version epoch without failing on unknown future
// fields. Returns isV2=true for v2 multi-slot containers, errNewerSchema when
// schema/version exceeds multiSlotVersion, or invalidStorage for malformed JSON.
func inspectProtectedEnvelope(name string, plain []byte) (bool, error) {
	var rawMap map[string]json.RawMessage
	if !decodeLocalJSON(plain, &rawMap) || rawMap == nil {
		return false, invalidStorage
	}
	parseIntField := func(raw json.RawMessage) (int, bool) {
		var n int
		if err := json.Unmarshal(raw, &n); err != nil {
			return 0, false
		}
		return n, true
	}
	switch name {
	case authorizationFile, membershipSlotsFile:
		if rawSchema, ok := rawMap["schema"]; ok {
			s, ok := parseIntField(rawSchema)
			if !ok {
				return false, invalidStorage
			}
			if s > multiSlotVersion {
				return false, errNewerSchema
			}
		}
		if rawVer, ok := rawMap["version"]; ok {
			v, ok := parseIntField(rawVer)
			if !ok {
				return false, invalidStorage
			}
			if v > multiSlotVersion {
				return false, errNewerSchema
			}
			if v == multiSlotVersion {
				return true, nil
			}
			if v != 0 {
				return false, invalidStorage
			}
		}
		return false, nil
	case stateFile, historyFile, quotaCacheFile, personalFile, personalViewFile:
		// Note: legacy v1 personalCache uses uppercase "Schema", while v2
		// multi-slot stores always use lowercase "schema".
		if rawSchema, ok := rawMap["schema"]; ok {
			s, ok := parseIntField(rawSchema)
			if !ok {
				return false, invalidStorage
			}
			if s > multiSlotVersion {
				return false, errNewerSchema
			}
			if s == multiSlotVersion {
				return true, nil
			}
			return false, invalidStorage
		}
		return false, nil
	default:
		if rawSchema, ok := rawMap["schema"]; ok {
			if s, ok := parseIntField(rawSchema); ok && s > multiSlotVersion {
				return false, errNewerSchema
			}
		}
		if rawVer, ok := rawMap["version"]; ok {
			if v, ok := parseIntField(rawVer); ok && v > multiSlotVersion {
				return false, errNewerSchema
			}
		}
		return false, nil
	}
}

// checkDiskSchemaEpoch inspects an existing on-disk file without acquiring any
// new business locks. It returns errNewerSchema if the file carries a
// schema/version higher than multiSlotVersion, and fails closed with
// invalidStorage on non-ErrNotExist read errors or when a protected file fails
// to unseal in an encrypted storage directory.
func (dirs paths) checkDiskSchemaEpoch(name string) error {
	if strings.TrimSpace(dirs.data) == "" || strings.TrimSpace(name) == "" {
		return nil
	}
	raw, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return invalidStorage
	}
	plain := raw
	if slices.Contains(protectedStorageFiles, name) {
		unsealed, unsealErr := dirs.unseal(name, raw)
		if unsealErr != nil {
			if dirs.isStorageEncrypted() {
				return invalidStorage
			}
		} else {
			plain = unsealed
		}
	}
	if _, envErr := inspectProtectedEnvelope(name, plain); errors.Is(envErr, errNewerSchema) {
		return errNewerSchema
	}
	return nil
}

// guardWrite enforces pre-write hot-upgrade safety inside the caller's existing
// business lock without acquiring any additional business locks:
//  1. Rejects non-regular target paths as invalidStorage.
//  2. Refuses writes with errStaleProcess when a newer plugin version is
//     already installed on disk.
//  3. Refuses writes with errNewerSchema when the target file on disk already
//     has a schema/version newer than multiSlotVersion.
func (dirs paths) guardWrite(name string) error {
	if strings.TrimSpace(dirs.data) != "" && strings.TrimSpace(name) != "" {
		target := filepath.Join(dirs.data, name)
		if info, err := lstatFile(target); err == nil {
			if !info.Mode().IsRegular() {
				return invalidStorage
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return invalidStorage
		}
	}
	if dirs.detectInstalledUpgrade() != "" {
		return errStaleProcess
	}
	return dirs.checkDiskSchemaEpoch(name)
}

func isSingleSlotDecodeTarget(value any) bool {
	switch value.(type) {
	case *membership, *stateData, *personalCache, *quotaCache, *bookFile:
		return true
	default:
		return false
	}
}

func isV2StoreDecodeTarget(value any) bool {
	switch value.(type) {
	case *stateStore, *personalStore, *quotaStore, *historyStore:
		return true
	default:
		return false
	}
}

// decodeProtected forward-compatibly decodes plain JSON into value.
func (dirs paths) decodeProtected(name string, plain []byte, value any) bool {
	return dirs.decodeProtectedWithErr(name, plain, value) == nil
}

// decodeProtectedWithErr forward-compatibly decodes plain JSON into value while
// explicitly rejecting future higher-schema files with errNewerSchema. For
// single-slot pointer types (*membership, *stateData, *personalCache,
// *quotaCache, *bookFile) read via dirs.load/loadMigrating on a v2 multi-slot
// file, it transparently extracts the active login's slot (or sole slot).
func (dirs paths) decodeProtectedWithErr(name string, plain []byte, value any) error {
	isV2, envErr := inspectProtectedEnvelope(name, plain)
	if envErr != nil {
		return envErr
	}
	if !isV2 && isV2StoreDecodeTarget(value) {
		return invalidStorage
	}
	if !(isV2 && isSingleSlotDecodeTarget(value)) {
		if decodeLocalJSON(plain, value) {
			if dst, ok := value.(*membership); ok && name == authorizationFile {
				if *dst == (membership{}) {
					return invalidStorage
				}
				if login := dirs.login(); login != "" && dst.Permit.Salt != "" && dst.Permit.Code != "" && !dst.Permit.matchesIdentity(login) {
					*dst = membership{}
					return invalidStorage
				}
			}
			return nil
		}
		return invalidStorage
	}
	switch dst := value.(type) {
	case *membership:
		if name != authorizationFile {
			return invalidStorage
		}
		var mf membershipFile
		if !decodeLocalJSON(plain, &mf) {
			return invalidStorage
		}
		store, _, ok := mf.toStore()
		if !ok || len(store.Slots) == 0 {
			return invalidStorage
		}
		if login := dirs.login(); login != "" {
			if _, slot, found := store.slotForLogin(login); found {
				*dst = slot.Member
				return nil
			}
			return invalidStorage
		}
		if len(store.Slots) == 1 {
			for _, slot := range store.Slots {
				*dst = slot.Member
				return nil
			}
		}
		return invalidStorage
	case *stateData:
		if name != stateFile {
			return invalidStorage
		}
		var ss stateStore
		if !decodeLocalJSON(plain, &ss) || ss.Schema != multiSlotVersion {
			return invalidStorage
		}
		if key := loginSlotKey(dirs.login()); key != "" {
			if st, ok := ss.Slots[key]; ok {
				*dst = st
				return nil
			}
			if len(ss.Slots) == 0 && ss.Legacy != nil {
				*dst = *ss.Legacy
				return nil
			}
			return invalidStorage
		}
		if len(ss.Slots) == 1 {
			for _, st := range ss.Slots {
				*dst = st
				return nil
			}
		}
		if len(ss.Slots) == 0 && ss.Legacy != nil {
			*dst = *ss.Legacy
			return nil
		}
		return invalidStorage
	case *personalCache:
		if name != personalFile && name != personalViewFile {
			return invalidStorage
		}
		var ps personalStore
		if !decodeLocalJSON(plain, &ps) || ps.Schema != multiSlotVersion {
			return invalidStorage
		}
		if key := loginSlotKey(dirs.login()); key != "" {
			if pc, ok := ps.Slots[key]; ok {
				*dst = pc
				return nil
			}
			return invalidStorage
		}
		if len(ps.Slots) == 1 {
			for _, pc := range ps.Slots {
				*dst = pc
				return nil
			}
		}
		return invalidStorage
	case *quotaCache:
		if name != quotaCacheFile {
			return invalidStorage
		}
		var qs quotaStore
		if !decodeLocalJSON(plain, &qs) || qs.Schema != multiSlotVersion {
			return invalidStorage
		}
		if key := loginSlotKey(dirs.login()); key != "" {
			if qc, ok := qs.Slots[key]; ok {
				*dst = qc
				return nil
			}
			return invalidStorage
		}
		if len(qs.Slots) == 1 {
			for _, qc := range qs.Slots {
				*dst = qc
				return nil
			}
		}
		return invalidStorage
	case *bookFile:
		if name != historyFile {
			return invalidStorage
		}
		var hs historyStore
		if !decodeLocalJSON(plain, &hs) || hs.Schema != multiSlotVersion {
			return invalidStorage
		}
		if key := loginSlotKey(dirs.login()); key != "" {
			if bf, ok := hs.Slots[key]; ok && bf != nil {
				*dst = *bf
				return nil
			}
			return invalidStorage
		}
		if len(hs.Slots) == 1 {
			for _, bf := range hs.Slots {
				if bf != nil {
					*dst = *bf
					return nil
				}
			}
		}
		return invalidStorage
	}
	return invalidStorage
}
