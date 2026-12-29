package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// v0421Membership mirrors the exact v0.4.21 membership JSON schema decoded with
// json.Decoder.DisallowUnknownFields(). If v0.4.22+ writes unknown fields such
// as "version" or "slots" into membership.dat for a single-slot user, a
// still-running pre-upgrade v0.4.21 MCP process fails decoding with "storage"
// and shows the invite/join screen.
type v0421Membership struct {
	Permit      permit `json:"permit"`
	Upload      string `json:"upload"`
	Server      string `json:"Server"`
	Cert        string `json:"Cert,omitempty"`
	Scope       scope  `json:"Scope"`
	SessionSalt string `json:"sessionSalt,omitempty"`
}

func decodeStrictV0421Membership(plain []byte) (v0421Membership, error) {
	var out v0421Membership
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return v0421Membership{}, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return v0421Membership{}, errors.New("trailing JSON data")
	}
	return out, nil
}

func TestSingleSlotSyncKeepsMembershipV1CompatibleForPreUpgradeMCP(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)

	const acctA = "alice@example.invalid"
	const acctB = "bob@example.invalid"

	famA := newFakeFamilyForAccount(now, acctA, "FamilyA", "fam-a-v0421-compat")
	srvA := httptest.NewServer(famA)
	t.Cleanup(srvA.Close)

	famB := newFakeFamilyForAccount(now, acctB, "FamilyB", "fam-b-v0421-compat")
	srvB := httptest.NewServer(famB)
	t.Cleanup(srvB.Close)

	var currentLogin atomic.Value
	currentLogin.Store(acctA)
	prevID := identitySource
	identitySource = func() string { return currentLogin.Load().(string) }
	t.Cleanup(func() { identitySource = prevID })

	prevUsage := usageSource
	usageSource = func(_ context.Context, _ paths) []byte {
		return quotaDocumentFor(now, currentLogin.Load().(string), 0.70)
	}
	t.Cleanup(func() { usageSource = prevUsage })

	// 1. Seed legacy v0.4.21 v1 single-slot files for Account A (no membership-slots.dat yet).
	legacyMember := membership{
		Server: srvA.URL,
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: famA.permit,
			Upload: famA.upload,
		},
	}
	if err := dirs.save(authorizationFile, legacyMember); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(stateFile, stateData{
		Version:   "0.4.21",
		Interval:  300,
		LastState: "sent",
		Sent:      now.Add(-10 * time.Minute).UnixMilli(),
		Next:      now.Add(-time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := dirs.save(verifiedCallsFile, verifiedCallBook{
		Login: verifiedCallsBinding(acctA),
		Calls: map[string]call{
			"resp-v0421-compat-0001": {
				ID:     "resp-v0421-compat-0001",
				Model:  "gemini-4-carbon",
				At:     now.Add(-5 * time.Minute),
				tokens: tokens{Input: 120000, Output: 30000},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Run syncRun (triggers legacy single-slot migration) and persistSessionSalt.
	st := dirs.syncRun(true)
	if st.State != "sent" {
		t.Fatalf("expected sent after legacy single-slot sync, got %+v", st)
	}
	prevLayout := sessionSaltLayout
	sessionSaltLayout = func() (paths, error) { return dirs, nil }
	t.Cleanup(func() { sessionSaltLayout = prevLayout })
	legacyMember.persistSessionSalt("rotated-salt-0423")

	// 3. Raw membership.dat MUST remain strictly decodable by a v0.4.21 DisallowUnknownFields decoder.
	rawAuth, err := readFile(filepath.Join(dirs.data, authorizationFile), maxProtectedFileBytes)
	if err != nil {
		t.Fatalf("read membership.dat: %v", err)
	}
	plainAuth, err := dirs.unseal(authorizationFile, rawAuth)
	if err != nil {
		t.Fatalf("unseal membership.dat: %v", err)
	}
	v1Decoded, err := decodeStrictV0421Membership(plainAuth)
	if err != nil {
		t.Fatalf("v0.4.21 strict decoder failed on migrated single-slot membership.dat: %v (plain=%s)", err, string(plainAuth))
	}
	if v1Decoded.Server != srvA.URL || v1Decoded.Upload != famA.upload || v1Decoded.SessionSalt != "rotated-salt-0423" {
		t.Fatalf("unexpected v1 membership.dat contents: %+v", v1Decoded)
	}

	// 4. Meanwhile loadMemberships() MUST see the canonical non-legacy v2 slot metadata from membership-slots.dat.
	store, migrated, err := dirs.loadMemberships()
	if err != nil || migrated {
		t.Fatalf("expected canonical migrated single-slot store, migrated=%v err=%v", migrated, err)
	}
	slotA, ok := store.Slots[loginSlotKey(acctA)]
	if !ok || slotA.Legacy || slotA.AnchorBinding == "" || slotA.VerifiedBinding == "" || slotA.LocalBinding == "" {
		t.Fatalf("expected populated canonical slot A metadata, got ok=%v slot=%+v", ok, slotA)
	}
	if slotA.Member.SessionSalt != "rotated-salt-0423" {
		t.Fatalf("expected persisted session salt in slot A, got %q", slotA.Member.SessionSalt)
	}
	rawSlots, err := os.ReadFile(filepath.Join(dirs.data, membershipSlotsFile))
	if err != nil {
		t.Fatalf("expected encrypted membership-slots.dat sidecar: %v", err)
	}
	if bytes.Contains(bytes.ToLower(rawSlots), []byte(acctA)) {
		t.Fatal("membership-slots.dat leaked raw account email")
	}

	// 5. Corrupted membership-slots.dat MUST fail closed when paired with v1 membership.dat.
	if err := os.WriteFile(filepath.Join(dirs.data, membershipSlotsFile), []byte("corrupted-sidecar"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dirs.loadMemberships(); !errors.Is(err, invalidStorage) {
		t.Fatalf("expected corrupted membership-slots.dat to fail closed with invalidStorage, got %v", err)
	}
	// Restore valid sidecar before multi-account transition.
	if err := os.WriteFile(filepath.Join(dirs.data, membershipSlotsFile), rawSlots, 0600); err != nil {
		t.Fatal(err)
	}

	// 6. Joining a 2nd account B MUST switch membership.dat to v2 multi-slot (so stale v0.4.21 fails closed)
	// while keeping Account A and Account B fully isolated.
	currentLogin.Store(acctB)
	if _, err := dirs.join(srvB.URL+"#"+famB.secret+famB.permit.Code, scope{CLI: true, Desktop: true}); err != nil {
		t.Fatalf("join B failed: %v", err)
	}
	rawAuthMulti, err := readFile(filepath.Join(dirs.data, authorizationFile), maxProtectedFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	plainAuthMulti, err := dirs.unseal(authorizationFile, rawAuthMulti)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeStrictV0421Membership(plainAuthMulti); err == nil {
		t.Fatal("expected multi-slot membership.dat to reject legacy v0.4.21 single-slot decoder")
	}
	multiStore, _, err := dirs.loadMemberships()
	if err != nil || len(multiStore.Slots) != 2 {
		t.Fatalf("expected 2 isolated slots after joining B, got len=%d err=%v", len(multiStore.Slots), err)
	}

	// 7. Removing B via stopSlot drops back to 1 slot -> membership.dat becomes v1-compatible again while preserving A.
	if res := dirs.stopWithConsent(true); res.State != "off" {
		t.Fatalf("expected stop B to return off, got %+v", res)
	}
	rawAuthAfterDrop, err := readFile(filepath.Join(dirs.data, authorizationFile), maxProtectedFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	plainAuthAfterDrop, err := dirs.unseal(authorizationFile, rawAuthAfterDrop)
	if err != nil {
		t.Fatal(err)
	}
	if decodedAfterDrop, err := decodeStrictV0421Membership(plainAuthAfterDrop); err != nil || decodedAfterDrop.Upload != famA.upload {
		t.Fatalf("expected single-slot v1 membership.dat for A after dropping B, got %+v err=%v", decodedAfterDrop, err)
	}

	// 8. If a stale v0.4.21 stop deletes membership.dat leaving membership-slots.dat behind,
	// loadMemberships must cleanly report os.ErrNotExist ("off"), not "storage".
	if err := os.Remove(filepath.Join(dirs.data, authorizationFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dirs.loadMemberships(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist when membership.dat is absent, got %v", err)
	}
	if got := dirs.currentStatus(); got.State != "off" {
		t.Fatalf("expected state=off when membership.dat removed, got %+v", got)
	}
}

func TestPanelDetectsOnDiskUpgradeAndReturnsRestartRequired(t *testing.T) {
	newTestSession := func(t *testing.T, pluginDir string) (*panelSession, paths) {
		t.Helper()
		dirs := testPaths(t)
		stubIdentity(t, account)
		fakeExe := filepath.Join(pluginDir, "agy-usage.exe")
		if err := os.WriteFile(fakeExe, []byte("stub"), 0600); err != nil {
			t.Fatal(err)
		}
		prevExe := executablePath
		executablePath = func() (string, error) { return fakeExe, nil }
		t.Cleanup(func() { executablePath = prevExe })
		return newPanelSession(dirs), dirs
	}

	t.Run("missing metadata fails open to normal status", func(t *testing.T) {
		pluginDir := t.TempDir()
		session, dirs := newTestSession(t, pluginDir)
		if got := dirs.detectInstalledUpgrade(); got != "" {
			t.Fatalf("expected empty upgrade detection when no metadata exists, got %q", got)
		}
		res := dirs.panelStatus()
		if res.Local.State != "off" || res.ReportState != "" {
			t.Fatalf("expected normal off status, got %+v", res)
		}
		_ = session
	})

	t.Run("equal or older version fails open", func(t *testing.T) {
		pluginDir := t.TempDir()
		_, dirs := newTestSession(t, pluginDir)
		for _, ver := range []string{version, "0.4.21", "0.0.1"} {
			if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"`+ver+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pluginDir, "plugin.json"), []byte(`{"version":"`+ver+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if got := dirs.detectInstalledUpgrade(); got != "" {
				t.Fatalf("expected empty upgrade detection for version %q, got %q", ver, got)
			}
		}
	})

	t.Run("newer manifest.json triggers restart-required and blocks stale writes", func(t *testing.T) {
		pluginDir := t.TempDir()
		session, dirs := newTestSession(t, pluginDir)
		if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(`{"version":"9.9.9"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if got := dirs.detectInstalledUpgrade(); got != "9.9.9" {
			t.Fatalf("expected 9.9.9, got %q", got)
		}
		res := dirs.panelStatus()
		if res.Local.State != restartRequiredState || res.ReportState != restartRequiredState || res.Local.InstalledVersion != "9.9.9" || res.Local.Version != version {
			t.Fatalf("unexpected restart-required panelStatus: %+v", res)
		}

		// Even an authenticated write action (join) must return restart-required instead of mutating disk.
		token := extractInjectedPanelToken(t, session)
		rpcRes, rpcErr := session.handlePanelRPC(rpcRequest{
			JSONRPC: "2.0",
			ID:      json.RawMessage("77"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"family_panel_action","arguments":{"op":"join","invite":"https://family.test/#` + strings.Repeat("a", 80) + `","panelToken":"` + token + `"}}`),
		})
		if rpcErr != nil {
			t.Fatalf("unexpected RPC error: %+v", rpcErr)
		}
		raw, _ := json.Marshal(rpcRes)
		if !strings.Contains(string(raw), `"state":"restart-required"`) || !strings.Contains(string(raw), `"installedVersion":"9.9.9"`) {
			t.Fatalf("expected restart-required structuredContent from stale write, got %s", string(raw))
		}
	})

	t.Run("newer plugin.json detected when manifest.json absent", func(t *testing.T) {
		pluginDir := t.TempDir()
		_, dirs := newTestSession(t, pluginDir)
		if err := os.WriteFile(filepath.Join(pluginDir, "plugin.json"), []byte(`{"version":"9.9.8"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if got := dirs.detectInstalledUpgrade(); got != "9.9.8" {
			t.Fatalf("expected 9.9.8 from plugin.json, got %q", got)
		}
	})

	t.Run("newer staged plugin-updates descriptor detected", func(t *testing.T) {
		pluginDir := t.TempDir()
		_, dirs := newTestSession(t, pluginDir)
		stagedDir := filepath.Join(dirs.trustedDataDir(), "plugin-updates")
		if err := os.MkdirAll(stagedDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stagedDir, clientKind+".json"), []byte(`{"version":"9.9.7"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if got := dirs.detectInstalledUpgrade(); got != "9.9.7" {
			t.Fatalf("expected 9.9.7 from staged descriptor, got %q", got)
		}
	})

	t.Run("oversized and non-regular metadata files rejected", func(t *testing.T) {
		pluginDir := t.TempDir()
		_, dirs := newTestSession(t, pluginDir)
		// Oversized manifest.json (>32 KiB) must be ignored.
		oversized := `{"version":"9.9.9","pad":"` + strings.Repeat("x", maxDiskVersionFileBytes+128) + `"}`
		if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), []byte(oversized), 0600); err != nil {
			t.Fatal(err)
		}
		// Directory named plugin.json must be ignored.
		if err := os.Mkdir(filepath.Join(pluginDir, "plugin.json"), 0700); err != nil {
			t.Fatal(err)
		}
		if got := dirs.detectInstalledUpgrade(); got != "" {
			t.Fatalf("expected oversized/directory metadata to be ignored, got %q", got)
		}
	})

	t.Run("symlink manifest.json rejected", func(t *testing.T) {
		pluginDir := t.TempDir()
		_, dirs := newTestSession(t, pluginDir)
		target := filepath.Join(t.TempDir(), "real-manifest.json")
		if err := os.WriteFile(target, []byte(`{"version":"9.9.9"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(pluginDir, "manifest.json")); err != nil {
			t.Skipf("symlink creation unavailable in this environment: %v", err)
		}
		if got := dirs.detectInstalledUpgrade(); got != "" {
			t.Fatalf("expected symlink manifest.json to be rejected, got %q", got)
		}
	})
}

func TestPanelHTMLBlocksSetupOnStorageAndRestartRequired(t *testing.T) {
	if !strings.Contains(familyPanel, `const noJoinStates = ["storage", "restart-required"];`) {
		t.Fatal("panel.html missing noJoinStates guard for storage and restart-required")
	}
	if !strings.Contains(familyPanel, `"restart-required":`) {
		t.Fatal("panel.html missing restart-required message")
	}
	if !strings.Contains(familyPanel, `const canJoin = !blockJoin && (!enrolled || ["denied", "expired", "identity"].includes(status));`) {
		t.Fatal("panel.html draw() must suppress canJoin for storage and restart-required states")
	}
}
