package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchNeedsRestartBeyondDetectsInPlaceManifestAndPluginUpgrade(t *testing.T) {
	setupWatchDirs := func(t *testing.T) (paths, string) {
		t.Helper()
		dirs := testPaths(t)
		stubIdentity(t, account)

		// Isolate env audit so local dev proxies/hosts never interfere.
		prevEnv := environSource
		prevHosts := hostsFileReader
		environSource = func() []string { return nil }
		hostsFileReader = func() ([]byte, error) { return nil, nil }
		t.Cleanup(func() {
			environSource = prevEnv
			hostsFileReader = prevHosts
		})

		pluginDir := t.TempDir()
		fakeExe := filepath.Join(pluginDir, "agy-usage")
		if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
			t.Fatal(err)
		}
		prevExe := executablePath
		executablePath = func() (string, error) { return fakeExe, nil }
		t.Cleanup(func() { executablePath = prevExe })

		// Enable plugin manifest and seed membership so watchLoop enters its tick body.
		cfgPluginDir := filepath.Join(dirs.home, ".gemini", "config", "plugins", "agy-usage")
		if err := os.MkdirAll(cfgPluginDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgPluginDir, "plugin.json"), []byte(`{"name":"agy-usage"}`), 0600); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		fam := newFakeFamily(now)
		member := membership{
			Server: "https://family.example.invalid",
			Scope:  scope{CLI: true},
			redemption: redemption{
				Permit: fam.permit,
				Upload: fam.upload,
			},
		}
		if err := dirs.save(authorizationFile, member); err != nil {
			t.Fatal(err)
		}
		return dirs, pluginDir
	}

	for _, metaFile := range []string{"manifest.json", "plugin.json"} {
		t.Run("in-place "+metaFile+" upgrade triggers watchNeedsRestartBeyond and watchLoop spawn", func(t *testing.T) {
			dirs, pluginDir := setupWatchDirs(t)
			if dirs.watchNeedsRestartBeyond("", "") {
				t.Fatal("expected watchNeedsRestartBeyond to be false before upgrade")
			}

			if err := os.WriteFile(filepath.Join(pluginDir, metaFile), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
				t.Fatal(err)
			}

			if !dirs.watchNeedsRestartBeyond("", "") {
				t.Fatalf("expected watchNeedsRestartBeyond(\"\", \"\") == true after in-place %s upgrade", metaFile)
			}
			if dirs.watchNeedsRestartBeyond("", "9.9.9") {
				t.Fatalf("expected watchNeedsRestartBeyond(\"\", \"9.9.9\") == false when skipVersion matches installed version")
			}
			if !dirs.watchNeedsRestartBeyond("9.9.10", "9.9.9") {
				t.Fatalf("expected watchNeedsRestartBeyond(\"9.9.10\", \"9.9.9\") == true for strictly newer version")
			}

			var spawns atomic.Int32
			stopCh := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				dirs.watchLoop("", 5*time.Millisecond, func() {
					spawns.Add(1)
				}, stopCh)
			}()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				close(stopCh)
				t.Fatalf("watchLoop did not exit within timeout after in-place %s upgrade", metaFile)
			}
			if spawns.Load() != 1 {
				t.Fatalf("expected watchLoop to call spawn once, got %d", spawns.Load())
			}
		})
	}
}

func TestDetectInstalledUpgradeCustomDataDirStaged(t *testing.T) {
	dirs := testPaths(t)
	// Simulate custom AGY_FAMILY_DATA_DIR differing from dirs.trustedDataDir().
	customData := filepath.Join(t.TempDir(), "custom-agy-data")
	if err := os.MkdirAll(customData, 0700); err != nil {
		t.Fatal(err)
	}
	dirs.data = customData

	pluginDir := t.TempDir()
	fakeExe := filepath.Join(pluginDir, "agy-usage")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	prevExe := executablePath
	executablePath = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() { executablePath = prevExe })

	if got := dirs.detectInstalledUpgrade(); got != "" {
		t.Fatalf("expected empty upgrade before staged file exists, got %q", got)
	}

	customUpdates := filepath.Join(customData, "plugin-updates")
	if err := os.MkdirAll(customUpdates, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customUpdates, clientKind+".json"), []byte(`{"version":"9.8.7"}`), 0600); err != nil {
		t.Fatal(err)
	}

	if got := dirs.detectInstalledUpgrade(); got != "9.8.7" {
		t.Fatalf("detectInstalledUpgrade() = %q, want %q", got, "9.8.7")
	}
	res := dirs.panelStatus()
	if res.Local.State != restartRequiredState || res.Local.InstalledVersion != "9.8.7" {
		t.Fatalf("expected restart-required for custom AGY_FAMILY_DATA_DIR staged upgrade, got %+v", res)
	}

	// If trustedDataDir also has a lower staged version, detectInstalledUpgrade picks the highest.
	trustedUpdates := filepath.Join(dirs.trustedDataDir(), "plugin-updates")
	if err := os.MkdirAll(trustedUpdates, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trustedUpdates, clientKind+".json"), []byte(`{"version":"9.8.6"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := dirs.detectInstalledUpgrade(); got != "9.8.7" {
		t.Fatalf("detectInstalledUpgrade() = %q, want highest %q", got, "9.8.7")
	}

	// Corrupt custom staged file must fail open safely (fall back to trustedDataDir or empty).
	if err := os.Remove(filepath.Join(trustedUpdates, clientKind+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customUpdates, clientKind+".json"), []byte(`{corrupt`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := dirs.detectInstalledUpgrade(); got != "" {
		t.Fatalf("expected corrupt custom staged descriptor to fail open, got %q", got)
	}
}

func TestPreWriteGuardBlocksStaleProcessAndNewerSchema(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	t.Run("stale process with newer installed version refuses all core writes", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		pluginDir := t.TempDir()
		fakeExe := filepath.Join(pluginDir, "agy-usage")
		if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
			t.Fatal(err)
		}
		prevExe := executablePath
		executablePath = func() (string, error) { return fakeExe, nil }
		t.Cleanup(func() { executablePath = prevExe })

		slotKey := loginSlotKey(account)
		fam := newFakeFamily(now)
		member := membership{
			Server: "https://family.example.invalid",
			Scope:  scope{CLI: true},
			redemption: redemption{
				Permit: fam.permit,
				Upload: fam.upload,
			},
		}
		binding := member.localBinding(account)
		uploadDigest := digest(member.Upload)

		// Seed valid v2 files before upgrade.
		if err := dirs.saveMemberships(membershipStore{
			Version: multiSlotVersion,
			Slots: map[string]membershipSlot{
				slotKey: {Binding: slotKey, Member: member},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.saveSlotState(slotKey, stateData{Version: version, LastState: "sent", Sent: now.UnixMilli(), Interval: 300}, false); err != nil {
			t.Fatal(err)
		}
		if err := dirs.saveQuotaStore(quotaStore{
			Schema: multiSlotVersion,
			Slots:  map[string]quotaCache{slotKey: {At: now.UnixMilli(), Raw: `{"ok":true}`, Binding: binding}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalFile, slotKey, personalCache{Binding: binding, At: now.UnixMilli()}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalViewFile, slotKey, personalCache{Binding: binding, Schema: personalViewSchema, At: now.UnixMilli()}); err != nil {
			t.Fatal(err)
		}
		origBook := &bookFile{Binding: uploadDigest, Pools: map[string][]bookWindow{}}
		if err := dirs.saveBookForSlot(slotKey, origBook); err != nil {
			t.Fatal(err)
		}

		tracked := []string{authorizationFile, membershipSlotsFile, stateFile, quotaCacheFile, personalFile, personalViewFile, historyFile}
		before := make(map[string][]byte, len(tracked))
		for _, name := range tracked {
			raw, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read %s before upgrade: %v", name, err)
			}
			before[name] = raw
		}

		// Simulate in-place upgrade on disk.
		if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
			t.Fatal(err)
		}

		if err := dirs.saveSlotState(slotKey, stateData{LastState: "overwritten"}, false); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveSlotState() err = %v, want errStaleProcess", err)
		}
		if err := dirs.saveQuotaStore(quotaStore{Schema: multiSlotVersion, Slots: map[string]quotaCache{slotKey: {At: 1, Raw: "new", Binding: binding}}}); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveQuotaStore() err = %v, want errStaleProcess", err)
		}
		if err := dirs.savePersonalSlot(personalFile, slotKey, personalCache{Binding: binding, At: 1}); !errors.Is(err, errStaleProcess) {
			t.Fatalf("savePersonalSlot(personal.dat) err = %v, want errStaleProcess", err)
		}
		if err := dirs.savePersonalSlot(personalViewFile, slotKey, personalCache{Binding: binding, Schema: personalViewSchema, At: 1}); !errors.Is(err, errStaleProcess) {
			t.Fatalf("savePersonalSlot(personal-view.dat) err = %v, want errStaleProcess", err)
		}
		if err := dirs.saveHistoryStore(historyStore{Schema: multiSlotVersion, Slots: map[string]*bookFile{slotKey: origBook}}); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveHistoryStore() err = %v, want errStaleProcess", err)
		}
		if err := dirs.saveBookForSlot(slotKey, origBook); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveBookForSlot() err = %v, want errStaleProcess", err)
		}
		if err := dirs.saveBook(origBook); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveBook() err = %v, want errStaleProcess", err)
		}
		if err := dirs.saveMemberships(membershipStore{Version: multiSlotVersion, Slots: map[string]membershipSlot{}}); !errors.Is(err, errStaleProcess) {
			t.Fatalf("saveMemberships() err = %v, want errStaleProcess", err)
		}

		for _, name := range tracked {
			after, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read %s after blocked writes: %v", name, err)
			}
			if !bytes.Equal(before[name], after) {
				t.Fatalf("%s was modified despite errStaleProcess guard", name)
			}
		}
	})

	t.Run("newer schema 3 files on disk refuse downgrade writes and stay unchanged", func(t *testing.T) {
		dirs := testPaths(t)
		stubIdentity(t, account)
		pluginDir := t.TempDir()
		fakeExe := filepath.Join(pluginDir, "agy-usage")
		if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
			t.Fatal(err)
		}
		prevExe := executablePath
		executablePath = func() (string, error) { return fakeExe, nil }
		t.Cleanup(func() { executablePath = prevExe })

		slotKey := loginSlotKey(account)
		v3SchemaDoc := map[string]any{
			"schema":      3,
			"slots":       map[string]any{},
			"futureEpoch": "v3-only",
		}
		v3MembershipDoc := map[string]any{
			"version":     3,
			"slots":       map[string]any{},
			"futureEpoch": "v3-only",
		}
		for _, name := range []string{stateFile, quotaCacheFile, personalFile, personalViewFile, historyFile} {
			if err := dirs.save(name, v3SchemaDoc); err != nil {
				t.Fatalf("seed v3 %s: %v", name, err)
			}
		}
		if err := dirs.save(authorizationFile, v3MembershipDoc); err != nil {
			t.Fatalf("seed v3 %s: %v", authorizationFile, err)
		}

		tracked := []string{authorizationFile, stateFile, quotaCacheFile, personalFile, personalViewFile, historyFile}
		before := make(map[string][]byte, len(tracked))
		for _, name := range tracked {
			raw, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read v3 %s: %v", name, err)
			}
			before[name] = raw
		}

		// Reads must explicitly recognize newer schema instead of silently falling back to v1.
		if _, _, err := dirs.loadStateStore(); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadStateStore() err = %v, want errNewerSchema", err)
		}
		if _, _, _, err := dirs.loadQuotaStore(); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadQuotaStore() err = %v, want errNewerSchema", err)
		}
		if _, _, err := dirs.loadPersonalStore(personalFile); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadPersonalStore(personal.dat) err = %v, want errNewerSchema", err)
		}
		if _, _, _, err := dirs.loadPersonalStoreMigrating(personalViewFile); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadPersonalStoreMigrating(personal-view.dat) err = %v, want errNewerSchema", err)
		}
		if _, _, _, err := dirs.loadHistoryStore(); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadHistoryStore() err = %v, want errNewerSchema", err)
		}
		if _, _, err := dirs.loadMemberships(); !errors.Is(err, errNewerSchema) {
			t.Fatalf("loadMemberships() err = %v, want errNewerSchema", err)
		}

		// Writes must all be rejected with errNewerSchema and preserve disk bytes.
		if err := dirs.saveSlotState(slotKey, stateData{LastState: "downgrade"}, false); !errors.Is(err, errNewerSchema) {
			t.Fatalf("saveSlotState() err = %v, want errNewerSchema", err)
		}
		if err := dirs.saveQuotaStore(quotaStore{Schema: multiSlotVersion, Slots: map[string]quotaCache{slotKey: {At: 1, Raw: "x", Binding: "b"}}}); !errors.Is(err, errNewerSchema) {
			t.Fatalf("saveQuotaStore() err = %v, want errNewerSchema", err)
		}
		if err := dirs.savePersonalSlot(personalFile, slotKey, personalCache{Binding: "b", At: 1}); !errors.Is(err, errNewerSchema) {
			t.Fatalf("savePersonalSlot(personal.dat) err = %v, want errNewerSchema", err)
		}
		if err := dirs.savePersonalSlot(personalViewFile, slotKey, personalCache{Binding: "b", Schema: personalViewSchema, At: 1}); !errors.Is(err, errNewerSchema) {
			t.Fatalf("savePersonalSlot(personal-view.dat) err = %v, want errNewerSchema", err)
		}
		book := &bookFile{Binding: "b", Pools: map[string][]bookWindow{}}
		if err := dirs.saveHistoryStore(historyStore{Schema: multiSlotVersion, Slots: map[string]*bookFile{slotKey: book}}); !errors.Is(err, errNewerSchema) {
			t.Fatalf("saveHistoryStore() err = %v, want errNewerSchema", err)
		}
		if err := dirs.saveBookForSlot(slotKey, book); !errors.Is(err, errNewerSchema) {
			t.Fatalf("saveBookForSlot() err = %v, want errNewerSchema", err)
		}
		if err := dirs.saveMemberships(membershipStore{Version: multiSlotVersion, Slots: map[string]membershipSlot{}}); !errors.Is(err, errNewerSchema) {
			t.Fatalf("saveMemberships() err = %v, want errNewerSchema", err)
		}

		for _, name := range tracked {
			after, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read v3 %s after blocked writes: %v", name, err)
			}
			if !bytes.Equal(before[name], after) {
				t.Fatalf("v3 %s was overwritten despite errNewerSchema guard", name)
			}
		}
	})
}

func TestSingleSlotV1StateRecoveryWhenMembershipSlotsExists(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	prevEnv := environSource
	prevHosts := hostsFileReader
	environSource = func() []string { return nil }
	hostsFileReader = func() ([]byte, error) { return nil, nil }
	t.Cleanup(func() {
		environSource = prevEnv
		hostsFileReader = prevHosts
	})

	t.Run("single slot recovers v1 state.dat and upgrades back to v2 even with membership-slots.dat present", func(t *testing.T) {
		dirs := testPaths(t)
		const acctA = "alice@example.invalid"
		stubIdentity(t, acctA)

		famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-v1-recover")
		srvA := httptest.NewServer(famA)
		t.Cleanup(srvA.Close)

		if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
			t.Fatalf("join A failed: %v", err)
		}

		// Confirm membership-slots.dat exists and slot.Legacy == false.
		store, migrated, err := dirs.loadMemberships()
		if err != nil || migrated || len(store.Slots) != 1 {
			t.Fatalf("expected canonical single-slot store, migrated=%v len=%d err=%v", migrated, len(store.Slots), err)
		}
		slotKey := loginSlotKey(acctA)
		slot := store.Slots[slotKey]
		if slot.Legacy {
			t.Fatal("expected canonical non-legacy single slot after join")
		}
		if _, err := os.Stat(filepath.Join(dirs.data, membershipSlotsFile)); err != nil {
			t.Fatalf("expected membership-slots.dat to exist: %v", err)
		}

		// Simulate an older lingering v0.4.21 process overwriting state.dat with a v1 stateData.
		wantSent := now.Add(-2 * time.Minute).UnixMilli()
		wantNext := now.Add(10 * time.Minute).UnixMilli()
		wantAudit := []string{"env-proxy:http_proxy"}
		v1State := stateData{
			Version:        version,
			Interval:       300,
			LastState:      "offline",
			Sent:           wantSent,
			Next:           wantNext,
			Retry:          15000,
			Pending:        &snapshot{Basis: basis, At: now.Add(-time.Minute).UnixMilli()},
			PendingBinding: slot.Member.localBinding(acctA),
			Audit:          wantAudit,
		}
		if err := dirs.save(stateFile, v1State); err != nil {
			t.Fatalf("write v1 state.dat: %v", err)
		}

		// currentStatus() must recover Sent, Pending, and Audit instead of silently zeroing.
		cur := dirs.currentStatus()
		if cur.Sent != wantSent || !cur.Pending || !slices.Equal(cur.Audit, wantAudit) {
			t.Fatalf("currentStatus() did not recover v1 state.dat: got Sent=%d Pending=%v Audit=%v", cur.Sent, cur.Pending, cur.Audit)
		}

		// syncRun(false) must recover v1 state.dat, preserve Sent/Pending, and persist it back as v2 stateStore.
		st := dirs.syncRun(false)
		if st.Sent != wantSent || !st.Pending {
			t.Fatalf("syncRun(false) did not preserve recovered v1 state: got %+v", st)
		}

		// Verify state.dat on disk is now v2 stateStore with slot populated and Legacy cleared.
		v2Store, wasV1, err := dirs.loadStateStore()
		if err != nil || wasV1 {
			t.Fatalf("expected state.dat to be upgraded back to v2, wasV1=%v err=%v", wasV1, err)
		}
		if v2Store.Legacy != nil {
			t.Fatalf("expected v2 stateStore.Legacy to be cleared, got %+v", v2Store.Legacy)
		}
		recovered, ok := v2Store.Slots[slotKey]
		if !ok || recovered.Sent != wantSent || recovered.Pending == nil || !slices.Equal(recovered.Audit, wantAudit) {
			t.Fatalf("unexpected upgraded v2 slot state: ok=%v state=%+v", ok, recovered)
		}
	})

	t.Run("multi-account does not inherit v1 legacy state across slots", func(t *testing.T) {
		dirs := testPaths(t)
		const acctA = "alice@example.invalid"
		const acctB = "bob@example.invalid"

		var currentLogin atomic.Value
		currentLogin.Store(acctA)
		prevID := identitySource
		identitySource = func() string { return currentLogin.Load().(string) }
		t.Cleanup(func() { identitySource = prevID })

		famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-multi-no-v1")
		srvA := httptest.NewServer(famA)
		t.Cleanup(srvA.Close)
		famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-multi-no-v1")
		srvB := httptest.NewServer(famB)
		t.Cleanup(srvB.Close)

		if _, err := dirs.join(srvA.URL+"#"+famA.secret+famA.permit.Code, scope{CLI: true}); err != nil {
			t.Fatal(err)
		}
		currentLogin.Store(acctB)
		if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true}); err != nil {
			t.Fatal(err)
		}

		// Overwrite state.dat with a v1 stateData; multi-slot currentStatus must NOT claim it for B.
		if err := dirs.save(stateFile, stateData{
			Version:   "0.4.21",
			LastState: "sent",
			Sent:      now.Add(-time.Minute).UnixMilli(),
			Audit:     []string{"leaked-audit"},
		}); err != nil {
			t.Fatal(err)
		}

		cur := dirs.currentStatus()
		if cur.Sent != 0 || len(cur.Audit) != 0 {
			t.Fatalf("multi-account slot B must not inherit v1 legacy state.dat, got %+v", cur)
		}
	})
}

func TestLocalStorageForwardCompatUnknownFieldsAndNewerSchema(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	if err := ensureDataDir(dirs.data); err != nil {
		t.Fatal(err)
	}

	// 1. preferences.json with unknown future fields must decode cleanly.
	prefsPath := filepath.Join(dirs.data, localPrefsFile)
	if err := os.WriteFile(prefsPath, []byte(`{"autoUpgrade":true,"futureTheme":"dark","futureNested":{"x":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !dirs.localAutoUpgradeEnabled() {
		t.Fatal("preferences.json with unknown future fields must decode with autoUpgrade=true")
	}
	if err := os.WriteFile(prefsPath, []byte(`{"autoUpgrade":false,"futureFlag":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	if dirs.localAutoUpgradeEnabled() {
		t.Fatal("preferences.json with unknown future fields must respect autoUpgrade=false")
	}
	// Trailing garbage must still be rejected fail-safe.
	if err := os.WriteFile(prefsPath, []byte(`{"autoUpgrade":true} trailing`), 0600); err != nil {
		t.Fatal(err)
	}
	if dirs.localAutoUpgradeEnabled() {
		t.Fatal("preferences.json with trailing garbage must fail safe to false")
	}

	// 2. storage-sealed.dat with unknown future fields must remain valid.
	if err := dirs.save(storageSealFile, map[string]any{
		"v":           storageSealVersion,
		"sealed":      true,
		"at":          now.UnixMilli(),
		"futureField": "forward-compat",
	}); err != nil {
		t.Fatal(err)
	}
	if !dirs.hasValidStorageSeal() {
		t.Fatal("storage-sealed.dat with unknown future fields must pass hasValidStorageSeal()")
	}

	// 3. v2 stores with unknown future fields (top-level & per-slot) must decode cleanly.
	slotKey := loginSlotKey(account)
	fam := newFakeFamily(now)
	member := membership{
		Server: "https://family.example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: fam.permit,
			Upload: fam.upload,
		},
	}
	binding := member.localBinding(account)
	uploadDigest := digest(member.Upload)

	// membership.dat (v2 with unknown future fields)
	memberMap := map[string]any{}
	rawMember, _ := json.Marshal(member)
	_ = json.Unmarshal(rawMember, &memberMap)
	memberMap["futureMemberField"] = "kept-out"
	if err := dirs.save(authorizationFile, map[string]any{
		"version":     multiSlotVersion,
		"futureStore": true,
		"slots": map[string]any{
			slotKey: map[string]any{
				"binding":         slotKey,
				"localBinding":    binding,
				"member":          memberMap,
				"futureSlotField": 123,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	mStore, _, err := dirs.loadMemberships()
	if err != nil || len(mStore.Slots) != 1 || mStore.Slots[slotKey].Member.Upload != fam.upload {
		t.Fatalf("loadMemberships() with unknown future fields failed: store=%+v err=%v", mStore, err)
	}
	var singleMember membership
	if err := dirs.load(authorizationFile, &singleMember); err != nil || singleMember.Upload != fam.upload {
		t.Fatalf("dirs.load(membership.dat, &membership) with unknown future fields failed: m=%+v err=%v", singleMember, err)
	}

	// state.dat (v2 with unknown future fields)
	wantSent := now.Add(-time.Minute).UnixMilli()
	if err := dirs.save(stateFile, map[string]any{
		"schema":      multiSlotVersion,
		"futureStore": "ok",
		"slots": map[string]any{
			slotKey: map[string]any{
				"version":     version,
				"interval":    300,
				"lastState":   "sent",
				"sent":        wantSent,
				"futureState": []int{1, 2, 3},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	sStore, _, err := dirs.loadStateStore()
	if err != nil || sStore.Slots[slotKey].Sent != wantSent {
		t.Fatalf("loadStateStore() with unknown future fields failed: store=%+v err=%v", sStore, err)
	}
	var singleState stateData
	if err := dirs.load(stateFile, &singleState); err != nil || singleState.Sent != wantSent {
		t.Fatalf("dirs.load(state.dat, &stateData) with unknown future fields failed: st=%+v err=%v", singleState, err)
	}

	// quota.json (v2 with unknown future fields)
	if err := dirs.save(quotaCacheFile, map[string]any{
		"schema":      multiSlotVersion,
		"futureQuota": true,
		"slots": map[string]any{
			slotKey: map[string]any{
				"at":          now.UnixMilli(),
				"raw":         `{"models":[]}`,
				"binding":     binding,
				"futureField": "v",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	qStore, _, _, err := dirs.loadQuotaStore()
	if err != nil || qStore.Slots[slotKey].Raw != `{"models":[]}` {
		t.Fatalf("loadQuotaStore() with unknown future fields failed: store=%+v err=%v", qStore, err)
	}
	var singleQuota quotaCache
	if err := dirs.load(quotaCacheFile, &singleQuota); err != nil || singleQuota.Raw != `{"models":[]}` {
		t.Fatalf("dirs.load(quota.json, &quotaCache) with unknown future fields failed: qc=%+v err=%v", singleQuota, err)
	}

	// personal-view.dat (v2 with unknown future fields)
	if err := dirs.save(personalViewFile, map[string]any{
		"schema":         multiSlotVersion,
		"futurePersonal": 99,
		"slots": map[string]any{
			slotKey: map[string]any{
				"Binding":     binding,
				"Schema":      personalViewSchema,
				"At":          now.UnixMilli(),
				"Samples":     []any{},
				"futureField": "ignored",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	pStore, _, err := dirs.loadPersonalStore(personalViewFile)
	if err != nil || pStore.Slots[slotKey].Binding != binding {
		t.Fatalf("loadPersonalStore() with unknown future fields failed: store=%+v err=%v", pStore, err)
	}
	var singlePersonal personalCache
	if err := dirs.load(personalViewFile, &singlePersonal); err != nil || singlePersonal.Binding != binding {
		t.Fatalf("dirs.load(personal-view.dat, &personalCache) with unknown future fields failed: pc=%+v err=%v", singlePersonal, err)
	}

	// history.json (v2 with unknown future fields)
	if err := dirs.save(historyFile, map[string]any{
		"schema":        multiSlotVersion,
		"futureHistory": "ok",
		"slots": map[string]any{
			slotKey: map[string]any{
				"binding":     uploadDigest,
				"pools":       map[string]any{},
				"futureField": true,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	hStore, _, _, err := dirs.loadHistoryStore()
	if err != nil || hStore.Slots[slotKey] == nil || hStore.Slots[slotKey].Binding != uploadDigest {
		t.Fatalf("loadHistoryStore() with unknown future fields failed: store=%+v err=%v", hStore, err)
	}
	var singleBook bookFile
	if err := dirs.load(historyFile, &singleBook); err != nil || singleBook.Binding != uploadDigest {
		t.Fatalf("dirs.load(history.json, &bookFile) with unknown future fields failed: bf=%+v err=%v", singleBook, err)
	}
}

func TestVSCodeAccountSwitchForwardCompatAndWriteGuards(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	pluginDir := t.TempDir()
	fakeExe := filepath.Join(pluginDir, "agy-usage")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	prevExe := executablePath
	executablePath = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() { executablePath = prevExe })

	// Enter encrypted storage mode by saving a protected file first.
	fam := newFakeFamily(now)
	member := membership{
		Server: "https://family.example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: fam.permit,
			Upload: fam.upload,
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	if !dirs.isStorageEncrypted() {
		t.Fatal("expected test storage directory to be in encrypted mode")
	}

	switchPath := filepath.Join(dirs.data, vscodeAccountSwitchFile)
	binding := anchorBinding(account)

	// 1. Unknown future fields must decode cleanly and not block observeVSCodeAccountWatermark.
	futurePayload := map[string]any{
		"active_binding": binding,
		"switched_at":    now.Add(-time.Minute).UnixNano(),
		"last_seen_at":   now.Add(-30 * time.Second).UnixNano(),
		"future_flag":    true,
		"future_nested":  map[string]any{"k": "v"},
	}
	rawFuture, err := json.Marshal(futurePayload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(switchPath, rawFuture, 0600); err != nil {
		t.Fatal(err)
	}
	gotState, err := dirs.loadVSCodeAccountSwitchState()
	if err != nil {
		t.Fatalf("loadVSCodeAccountSwitchState() with unknown future fields failed: %v", err)
	}
	if gotState.ActiveBinding != binding || gotState.SwitchedAt != now.Add(-time.Minute).UnixNano() {
		t.Fatalf("unexpected decoded state: %+v", gotState)
	}

	// Subsequent save in encrypted storage mode must succeed for non-protected plaintext file.
	wm, ok := dirs.observeVSCodeAccountWatermark(account, now, now)
	if !ok || wm.UnixNano() != now.Add(-time.Minute).UnixNano() {
		t.Fatalf("observeVSCodeAccountWatermark() = (%v, %v), want (%v, true)", wm, ok, now.Add(-time.Minute))
	}
	updated := vscodeAccountSwitchState{
		ActiveBinding: binding,
		SwitchedAt:    now.UnixNano(),
		LastSeenAt:    now.Add(time.Second).UnixNano(),
	}
	if err := dirs.saveVSCodeAccountSwitchState(updated); err != nil {
		t.Fatalf("saveVSCodeAccountSwitchState() in encrypted dir failed: %v", err)
	}

	// 2. Trailing garbage and invalid JSON must still be rejected fail-closed.
	for _, bad := range [][]byte{
		[]byte(`{"active_binding":"abc"} trailing`),
		[]byte(`{"active_binding":`),
	} {
		if err := os.WriteFile(switchPath, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := dirs.loadVSCodeAccountSwitchState(); !errors.Is(err, invalidStorage) {
			t.Fatalf("loadVSCodeAccountSwitchState(%q) err = %v, want invalidStorage", string(bad), err)
		}
		if _, ok := dirs.observeVSCodeAccountWatermark(account, now, now.Add(2*time.Second)); ok {
			t.Fatalf("observeVSCodeAccountWatermark(%q) must fail closed on invalid JSON", string(bad))
		}
	}

	// 3. Newer schema on disk blocks saveVSCodeAccountSwitchState with errNewerSchema.
	v3Switch := []byte(`{"schema":3,"active_binding":"future-binding","future_field":1}`)
	if err := os.WriteFile(switchPath, v3Switch, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveVSCodeAccountSwitchState(updated); !errors.Is(err, errNewerSchema) {
		t.Fatalf("saveVSCodeAccountSwitchState() on v3 file err = %v, want errNewerSchema", err)
	}
	afterV3, err := os.ReadFile(switchPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterV3, v3Switch) {
		t.Fatal("v3 vscode-account-switch.json was modified despite errNewerSchema guard")
	}

	// 4. Stale process with installed upgrade blocks saveVSCodeAccountSwitchState with errStaleProcess.
	validBytes := []byte(`{"active_binding":"keep-me","last_seen_at":123}`)
	if err := os.WriteFile(switchPath, validBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dirs.saveVSCodeAccountSwitchState(updated); !errors.Is(err, errStaleProcess) {
		t.Fatalf("saveVSCodeAccountSwitchState() after upgrade err = %v, want errStaleProcess", err)
	}
	afterStale, err := os.ReadFile(switchPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterStale, validBytes) {
		t.Fatal("vscode-account-switch.json was modified despite errStaleProcess guard")
	}
}

func TestSecondaryWriteDeleteAndStopSlotHotUpgradeGuards(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	setupSeededEncrypted := func(t *testing.T) (paths, string, string, string, string, string, map[string][]byte) {
		t.Helper()
		dirs := testPaths(t)
		stubIdentity(t, account)

		pluginDir := t.TempDir()
		fakeExe := filepath.Join(pluginDir, "agy-usage")
		if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
			t.Fatal(err)
		}
		prevExe := executablePath
		executablePath = func() (string, error) { return fakeExe, nil }
		t.Cleanup(func() { executablePath = prevExe })

		slotKey := loginSlotKey(account)
		fam := newFakeFamily(now)
		member := membership{
			Server: "https://family.example.invalid",
			Scope:  scope{CLI: true, Desktop: true},
			redemption: redemption{
				Permit: fam.permit,
				Upload: fam.upload,
			},
		}
		binding := member.localBinding(account)
		anchorKey := anchorBinding(account)
		verifiedKey := verifiedCallsBinding(account)

		if err := dirs.saveMemberships(membershipStore{
			Version: multiSlotVersion,
			Slots: map[string]membershipSlot{
				slotKey: {
					Binding:         slotKey,
					LocalBinding:    binding,
					AnchorBinding:   anchorKey,
					VerifiedBinding: verifiedKey,
					Member:          member,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.persistAnchorsUnlocked(anchorBook{
			Accounts: map[string]anchorAccount{
				anchorKey: {
					Proofs: map[string]desktopProof{
						"proof-1": {Owner: "owner-1", From: now.UnixNano(), At: now.UnixNano(), Until: now.UnixNano()},
					},
				},
			},
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := dirs.persistVerifiedCallsUnlocked(verifiedCallBook{
			Accounts: map[string]map[string]call{
				verifiedKey: {
					"call-1": {ID: "call-1", Model: "claude-sonnet-4-5", At: now},
				},
			},
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalFile, slotKey, personalCache{Binding: binding, At: now.UnixMilli()}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.savePersonalSlot(personalViewFile, slotKey, personalCache{Binding: binding, Schema: personalViewSchema, At: now.UnixMilli()}); err != nil {
			t.Fatal(err)
		}
		if err := dirs.save(storageSealFile, newStorageSealMarker()); err != nil {
			t.Fatal(err)
		}
		if !dirs.isStorageEncrypted() {
			t.Fatal("expected seeded storage directory to be encrypted")
		}

		tracked := []string{authorizationFile, membershipSlotsFile, anchorFile, verifiedCallsFile, personalFile, personalViewFile, storageSealFile}
		before := make(map[string][]byte, len(tracked))
		for _, name := range tracked {
			raw, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read %s before upgrade: %v", name, err)
			}
			before[name] = raw
		}
		return dirs, pluginDir, slotKey, binding, anchorKey, verifiedKey, before
	}

	t.Run("secondary write/delete paths and single-slot stopSlot refuse mutation after upgrade", func(t *testing.T) {
		dirs, pluginDir, slotKey, binding, anchorKey, verifiedKey, before := setupSeededEncrypted(t)

		// Install newer version on disk.
		if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
			t.Fatal(err)
		}

		// persistAnchorsUnlocked: both write and empty-book delete must fail with errStaleProcess.
		if err := dirs.persistAnchorsUnlocked(anchorBook{
			Accounts: map[string]anchorAccount{
				anchorKey: {
					Proofs: map[string]desktopProof{
						"proof-2": {Owner: "owner-2", From: now.UnixNano(), At: now.UnixNano(), Until: now.UnixNano()},
					},
				},
			},
		}, false); !errors.Is(err, errStaleProcess) {
			t.Fatalf("persistAnchorsUnlocked(write) err = %v, want errStaleProcess", err)
		}
		if err := dirs.persistAnchorsUnlocked(anchorBook{}, false); !errors.Is(err, errStaleProcess) {
			t.Fatalf("persistAnchorsUnlocked(delete) err = %v, want errStaleProcess", err)
		}

		// persistVerifiedCallsUnlocked and deleteVerifiedCallsAccountUnlocked must not write or delete.
		if err := dirs.persistVerifiedCallsUnlocked(verifiedCallBook{
			Accounts: map[string]map[string]call{
				verifiedKey: {
					"call-2": {ID: "call-2", Model: "claude-sonnet-4-5", At: now},
				},
			},
		}, false); !errors.Is(err, errStaleProcess) {
			t.Fatalf("persistVerifiedCallsUnlocked() err = %v, want errStaleProcess", err)
		}
		dirs.deleteVerifiedCallsAccountUnlocked(verifiedKey)

		// deletePersonalSlot must refuse both personal.dat and personal-view.dat.
		if err := dirs.deletePersonalSlot(personalFile, slotKey, binding); !errors.Is(err, errStaleProcess) {
			t.Fatalf("deletePersonalSlot(personal.dat) err = %v, want errStaleProcess", err)
		}
		if err := dirs.deletePersonalSlot(personalViewFile, slotKey, binding); !errors.Is(err, errStaleProcess) {
			t.Fatalf("deletePersonalSlot(personal-view.dat) err = %v, want errStaleProcess", err)
		}

		// Single-slot stopSlot must refuse clearing the 10 files and storage key.
		st := dirs.stopSlot(slotKey, account, "stopped")
		if st.State != invalidStorage.Error() {
			t.Fatalf("single-slot stopSlot() state = %q, want %q", st.State, invalidStorage.Error())
		}

		// All files must retain identical bytes, and storage key must still decrypt them.
		for name, want := range before {
			got, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read %s after blocked mutations: %v", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s was modified despite hot-upgrade guard", name)
			}
		}
		if !dirs.isStorageEncrypted() {
			t.Fatal("storage encryption state was cleared despite hot-upgrade guard")
		}
		if store, _, err := dirs.loadMemberships(); err != nil || len(store.Slots) != 1 {
			t.Fatalf("membership.dat became unreadable after blocked stopSlot: store=%+v err=%v", store, err)
		}
	})

	t.Run("empty-slot stopSlot refuses clearing remaining files and storage key after upgrade", func(t *testing.T) {
		dirs, pluginDir, slotKey, _, _, _, before := setupSeededEncrypted(t)
		// Remove membership.dat to hit the os.ErrNotExist / empty-slot cleanup branch.
		if err := os.Remove(filepath.Join(dirs.data, authorizationFile)); err != nil {
			t.Fatal(err)
		}
		delete(before, authorizationFile)

		if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
			t.Fatal(err)
		}

		st := dirs.stopSlot(slotKey, account, "stopped")
		if st.State != invalidStorage.Error() {
			t.Fatalf("empty-slot stopSlot() state = %q, want %q", st.State, invalidStorage.Error())
		}
		for name, want := range before {
			got, err := os.ReadFile(filepath.Join(dirs.data, name))
			if err != nil {
				t.Fatalf("read %s after blocked empty-slot stopSlot: %v", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s was modified by empty-slot stopSlot despite hot-upgrade guard", name)
			}
		}
		if !dirs.isStorageEncrypted() {
			t.Fatal("storage encryption state was cleared by empty-slot stopSlot despite hot-upgrade guard")
		}
	})
}

func TestWatchLoopExitsBeforeDesktopWatcherStepOnUpgrade(t *testing.T) {
	dirs := testPaths(t)
	stubIdentity(t, account)

	prevEnv := environSource
	prevHosts := hostsFileReader
	environSource = func() []string { return nil }
	hostsFileReader = func() ([]byte, error) { return nil, nil }
	t.Cleanup(func() {
		environSource = prevEnv
		hostsFileReader = prevHosts
	})

	pluginDir := t.TempDir()
	fakeExe := filepath.Join(pluginDir, "agy-usage")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	prevExe := executablePath
	executablePath = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() { executablePath = prevExe })

	cfgPluginDir := filepath.Join(dirs.home, ".gemini", "config", "plugins", "agy-usage")
	if err := os.MkdirAll(cfgPluginDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgPluginDir, "plugin.json"), []byte(`{"name":"agy-usage"}`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	fam := newFakeFamily(now)
	member := membership{
		Server: "https://family.example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: fam.permit,
			Upload: fam.upload,
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}

	// Stage an in-place upgrade before watchLoop starts its first tick.
	if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
		t.Fatal(err)
	}

	var desktopCalls atomic.Int32
	prevRunning := watchAgyRunning
	prevPersist := watchPersistDesktopFn
	watchAgyRunning = func() bool { return true }
	watchPersistDesktopFn = func(paths, time.Time, map[string]desktopLogStamp) error {
		desktopCalls.Add(1)
		return nil
	}
	t.Cleanup(func() {
		watchAgyRunning = prevRunning
		watchPersistDesktopFn = prevPersist
	})

	var spawns atomic.Int32
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		dirs.watchLoop("", 5*time.Millisecond, func() {
			spawns.Add(1)
		}, stopCh)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(stopCh)
		t.Fatal("watchLoop did not exit within timeout after upgrade")
	}
	if spawns.Load() != 1 {
		t.Fatalf("expected watchLoop to call spawn once, got %d", spawns.Load())
	}
	if desktopCalls.Load() != 0 {
		t.Fatalf("expected watchLoop to exit before desktopWatcher.step, but persistDesktopLogProofs ran %d times", desktopCalls.Load())
	}
}

func TestCheckDiskSchemaEpochEncryptedFailClosed(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)

	pluginDir := t.TempDir()
	fakeExe := filepath.Join(pluginDir, "agy-usage")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0700); err != nil {
		t.Fatal(err)
	}
	prevExe := executablePath
	executablePath = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() { executablePath = prevExe })

	// Put directory into encrypted mode.
	fam := newFakeFamily(now)
	member := membership{
		Server: "https://family.example.invalid",
		Scope:  scope{CLI: true},
		redemption: redemption{
			Permit: fam.permit,
			Upload: fam.upload,
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatal(err)
	}
	if !dirs.isStorageEncrypted() {
		t.Fatal("expected directory to be in encrypted mode")
	}

	// Protected files with an unknown/future ciphertext envelope must fail closed with invalidStorage.
	unknownEnvelope := []byte("AGY1\x09future-cipher-envelope-cannot-unseal")
	for _, name := range []string{stateFile, anchorFile, verifiedCallsFile, personalFile} {
		target := filepath.Join(dirs.data, name)
		if err := os.WriteFile(target, unknownEnvelope, 0600); err != nil {
			t.Fatal(err)
		}
		if err := dirs.checkDiskSchemaEpoch(name); !errors.Is(err, invalidStorage) {
			t.Fatalf("checkDiskSchemaEpoch(%s) = %v, want invalidStorage", name, err)
		}
		if err := dirs.guardWrite(name); !errors.Is(err, invalidStorage) {
			t.Fatalf("guardWrite(%s) = %v, want invalidStorage", name, err)
		}
	}

	// Direct writes without prior load must also be blocked and preserve disk bytes.
	if err := dirs.persistAnchorsUnlocked(anchorBook{
		Accounts: map[string]anchorAccount{
			anchorBinding(account): {
				Proofs: map[string]desktopProof{"p1": {Owner: "owner-1", From: now.UnixNano(), At: now.UnixNano(), Until: now.UnixNano()}},
			},
		},
	}, false); !errors.Is(err, invalidStorage) {
		t.Fatalf("persistAnchorsUnlocked() on unknown envelope err = %v, want invalidStorage", err)
	}
	if got, err := os.ReadFile(filepath.Join(dirs.data, anchorFile)); err != nil || !bytes.Equal(got, unknownEnvelope) {
		t.Fatalf("anchors.json was modified on unsealable envelope: err=%v", err)
	}

	if err := dirs.persistVerifiedCallsUnlocked(verifiedCallBook{
		Accounts: map[string]map[string]call{
			verifiedCallsBinding(account): {"c1": {ID: "c1", Model: "claude-sonnet-4-5", At: now}},
		},
	}, false); !errors.Is(err, invalidStorage) {
		t.Fatalf("persistVerifiedCallsUnlocked() on unknown envelope err = %v, want invalidStorage", err)
	}
	if got, err := os.ReadFile(filepath.Join(dirs.data, verifiedCallsFile)); err != nil || !bytes.Equal(got, unknownEnvelope) {
		t.Fatalf("verified-calls.json was modified on unsealable envelope: err=%v", err)
	}

	if err := dirs.deletePersonalSlot(personalFile, loginSlotKey(account)); !errors.Is(err, invalidStorage) {
		t.Fatalf("deletePersonalSlot() on unknown envelope err = %v, want invalidStorage", err)
	}
	if got, err := os.ReadFile(filepath.Join(dirs.data, personalFile)); err != nil || !bytes.Equal(got, unknownEnvelope) {
		t.Fatalf("personal.dat was modified on unsealable envelope: err=%v", err)
	}

	// Non-protected plaintext file in encrypted directory must skip unseal and succeed.
	if err := os.WriteFile(filepath.Join(dirs.data, vscodeAccountSwitchFile), []byte(`{"active_binding":"ok","last_seen_at":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dirs.checkDiskSchemaEpoch(vscodeAccountSwitchFile); err != nil {
		t.Fatalf("checkDiskSchemaEpoch(%s) = %v, want nil", vscodeAccountSwitchFile, err)
	}

	// Non-ErrNotExist read errors (e.g., file exceeding maxProtectedFileBytes) must fail closed with invalidStorage.
	oversized := bytes.Repeat([]byte("a"), maxProtectedFileBytes+1)
	if err := os.WriteFile(filepath.Join(dirs.data, quotaCacheFile), oversized, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dirs.checkDiskSchemaEpoch(quotaCacheFile); !errors.Is(err, invalidStorage) {
		t.Fatalf("checkDiskSchemaEpoch(oversized %s) = %v, want invalidStorage", quotaCacheFile, err)
	}
}
