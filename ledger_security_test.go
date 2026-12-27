package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stubAuthenticatedSealer installs an AES-256-GCM sealer on storageSealer to
// verify confidentiality, integrity, and fail-closed behavior across platforms
// (mirroring Windows DPAPI CryptProtectData/CryptUnprotectData semantics).
func stubAuthenticatedSealer(t *testing.T) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xA5 ^ i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	prev := storageSealer
	storageSealer = func(data []byte, encrypt bool) ([]byte, error) {
		if len(data) == 0 {
			return nil, invalidStorage
		}
		if encrypt {
			nonce := make([]byte, gcm.NonceSize())
			if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
				return nil, err
			}
			return gcm.Seal(nonce, nonce, data, nil), nil
		}
		if len(data) < gcm.NonceSize()+gcm.Overhead() {
			return nil, invalidStorage
		}
		nonce := data[:gcm.NonceSize()]
		plain, err := gcm.Open(nil, nonce, data[gcm.NonceSize():], nil)
		if err != nil {
			return nil, invalidStorage
		}
		return plain, nil
	}
	t.Cleanup(func() { storageSealer = prev })
}

func flipLastByte(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(raw) == 0 {
		t.Fatalf("file %s is empty", path)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatalf("tamper %s: %v", path, err)
	}
}

func TestProtectedLedgersEncryptAndFailClosedOnTamper(t *testing.T) {
	stubAuthenticatedSealer(t)
	var aclCalls atomic.Int32
	prevACL := dataDirACL
	dataDirACL = func(dir string) error {
		aclCalls.Add(1)
		return prevACL(dir)
	}
	t.Cleanup(func() { dataDirACL = prevACL })

	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	grant := testPermit(now)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("c", 64),
		},
	}
	if err := dirs.save(authorizationFile, member); err != nil {
		t.Fatalf("save authorization: %v", err)
	}

	// 1. verified-calls.json
	callID := "resp-sealed-verify-001"
	liveCall := call{
		ID:          callID,
		Model:       "gemini-4-carbon",
		At:          now.Add(-5 * time.Minute),
		Began:       now.Add(-5*time.Minute - time.Second),
		End:         now.Add(-5*time.Minute + time.Second),
		DesktopRoot: filepath.Join(dirs.roaming, "Antigravity"),
		tokens:      tokens{Input: 100000, Output: 25000, Read: 50000},
	}
	dirs.mergeAndPersistVerifiedCalls(account, map[string]call{callID: liveCall}, nil, now.Add(-time.Hour), now)

	// 2. anchors.json
	if err := dirs.persistDesktopProofs(account, map[string]call{callID: liveCall}, now); err != nil {
		t.Fatalf("persistDesktopProofs failed: %v", err)
	}

	// 3. history.json
	book := dirs.loadBook(member)
	book.Pools["Gemini"] = []bookWindow{{
		Start:  now.Add(-2 * time.Hour).UnixMilli(),
		End:    now.Add(-time.Hour).UnixMilli(),
		amount: amount{Input: 1.25, Output: 2.50, Cache: 0.25},
	}}
	dirs.saveBook(book)

	// 4. quota.json
	docWithEmail := strings.Replace(string(quotaDocument(now)), `"status":"SUCCESS"`, `"status":"SUCCESS","email":"`+account+`"`, 1)
	prevUsage := usageSource
	usageSource = func(context.Context, paths) []byte { return []byte(docWithEmail) }
	t.Cleanup(func() { usageSource = prevUsage })
	if _, err := dirs.quotaWithErr(t.Context(), member, account); err != nil {
		t.Fatalf("quotaWithErr failed: %v", err)
	}

	if aclCalls.Load() == 0 {
		t.Fatal("expected dataDirACL hook to be invoked when saving protected ledgers")
	}

	// Assert NONE of the 4 files contain readable plaintext JSON or sensitive fields on disk.
	checks := []struct {
		name      string
		forbidden []string
	}{
		{verifiedCallsFile, []string{callID, "gemini-4-carbon", `"calls"`, `"login"`}},
		{anchorFile, []string{`"proofs"`, `"pending"`, `"login"`, digest(callID)}},
		{historyFile, []string{`"pools"`, `"binding"`, `"Gemini"`, "1.25"}},
		{quotaCacheFile, []string{account, "Gemini Models", `"raw"`, `"binding"`}},
	}
	for _, tc := range checks {
		raw, err := os.ReadFile(filepath.Join(dirs.data, tc.name))
		if err != nil {
			t.Fatalf("missing persisted file %s: %v", tc.name, err)
		}
		if json.Valid(raw) {
			t.Fatalf("%s on disk is still plaintext JSON", tc.name)
		}
		text := string(raw)
		for _, needle := range tc.forbidden {
			if strings.Contains(text, needle) {
				t.Fatalf("%s leaked plaintext %q on disk", tc.name, needle)
			}
		}
	}

	// Confirm all 4 round-trip cleanly before tampering.
	if vc, ok := dirs.loadVerifiedCalls(); !ok || len(vc.Calls) != 1 {
		t.Fatalf("loadVerifiedCalls before tamper: ok=%v len=%d", ok, len(vc.Calls))
	}
	if ab := dirs.loadAnchors(); len(ab.Proofs) != 1 {
		t.Fatalf("loadAnchors before tamper: len=%d", len(ab.Proofs))
	}
	if hb := dirs.loadBook(member); len(hb.Pools["Gemini"]) != 1 {
		t.Fatalf("loadBook before tamper: %+v", hb.Pools)
	}
	if qc, ok := dirs.readCachedQuota(member, account, quotaCacheTTL); !ok || qc.Raw == "" {
		t.Fatalf("readCachedQuota before tamper failed: ok=%v", ok)
	}

	// Tamper 1 byte in each file and verify fail-closed reload + safe rebuild.
	for _, name := range []string{verifiedCallsFile, anchorFile, historyFile, quotaCacheFile} {
		flipLastByte(t, filepath.Join(dirs.data, name))
	}
	if _, ok := dirs.loadVerifiedCalls(); ok {
		t.Fatal("tampered verified-calls.json loaded instead of failing closed")
	}
	if ab := dirs.loadAnchors(); len(ab.Proofs) != 0 || ab.Login != "" {
		t.Fatalf("tampered anchors.json loaded instead of failing closed: %+v", ab)
	}
	if hb := dirs.loadBook(member); len(hb.Pools) != 0 {
		t.Fatalf("tampered history.json loaded instead of failing closed: %+v", hb.Pools)
	}
	if _, ok := dirs.readCachedQuota(member, account, quotaCacheTTL); ok {
		t.Fatal("tampered quota.json loaded instead of failing closed")
	}

	// Corrupted non-JSON bytes on disk must also fail closed.
	if err := os.WriteFile(filepath.Join(dirs.data, historyFile), []byte("{corrupt-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if hb := dirs.loadBook(member); len(hb.Pools) != 0 {
		t.Fatalf("corrupted history.json was accepted instead of failing closed: %+v", hb.Pools)
	}

	// Rebuilding after tamper succeeds cleanly.
	rebuilt := dirs.mergeAndPersistVerifiedCalls(account, map[string]call{callID: liveCall}, nil, now.Add(-time.Hour), now)
	if len(rebuilt) != 1 {
		t.Fatalf("expected rebuilt verified calls after tamper, got %+v", rebuilt)
	}
	if vc, ok := dirs.loadVerifiedCalls(); !ok || len(vc.Calls) != 1 {
		t.Fatalf("rebuilt verified-calls.json failed to reload: ok=%v book=%+v", ok, vc)
	}
}

func TestLegacyPlaintextLedgersMigrateAndReencrypt(t *testing.T) {
	stubAuthenticatedSealer(t)

	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	if err := os.MkdirAll(dirs.data, 0700); err != nil {
		t.Fatal(err)
	}

	grant := testPermit(now)
	member := membership{
		Server: "https://example.invalid",
		Scope:  scope{CLI: true, Desktop: true},
		redemption: redemption{
			Permit: grant,
			Upload: strings.Repeat("b", 64),
		},
	}

	// Seed all 4 ledgers as legacy plaintext JSON (as written by earlier Windows versions).
	const legacyCallID = "resp-legacy-plain-0001"
	legacyVC := verifiedCallBook{
		Login: verifiedCallsBinding(account),
		Calls: map[string]call{
			legacyCallID: {
				ID:     legacyCallID,
				Model:  "gemini-4-carbon",
				At:     now.Add(-20 * time.Minute),
				tokens: tokens{Input: 200000, Output: 50000, Read: 100000},
			},
		},
	}
	if err := writeJSON(filepath.Join(dirs.data, verifiedCallsFile), legacyVC); err != nil {
		t.Fatal(err)
	}

	legacyAnchor := anchorBook{
		Login: anchorBinding(account),
		Proofs: map[string]desktopProof{
			digest(legacyCallID): {
				Owner: digest(digest(legacyCallID) + account),
				From:  now.Add(-21 * time.Minute).UnixNano(),
				At:    now.Add(-20 * time.Minute).UnixNano(),
				Until: now.Add(-19 * time.Minute).UnixNano(),
			},
		},
	}
	if err := writeJSON(filepath.Join(dirs.data, anchorFile), legacyAnchor); err != nil {
		t.Fatal(err)
	}

	legacyHistory := bookFile{
		Binding: digest(member.Upload),
		Pools: map[string][]bookWindow{
			"Gemini": {{
				Start:  now.Add(-2 * time.Hour).UnixMilli(),
				End:    now.Add(-time.Hour).UnixMilli(),
				amount: amount{Input: 3.50, Output: 7.00, Cache: 0.50},
			}},
		},
	}
	if err := writeJSON(filepath.Join(dirs.data, historyFile), legacyHistory); err != nil {
		t.Fatal(err)
	}

	legacyQuota := quotaCache{
		At:      now.Add(-30 * time.Second).UnixMilli(),
		Raw:     string(quotaDocument(now)),
		Binding: member.localBinding(account),
	}
	if err := writeJSON(filepath.Join(dirs.data, quotaCacheFile), legacyQuota); err != nil {
		t.Fatal(err)
	}

	// Load all 4 ledgers: each must preserve legacy data and atomically re-encrypt on disk.
	merged := dirs.mergeAndPersistVerifiedCalls(account, nil, nil, now.Add(-time.Hour), now)
	if len(merged) != 1 || merged[legacyCallID].Input != 200000 {
		t.Fatalf("legacy plaintext verified-calls.json lost data during upgrade: %+v", merged)
	}
	if ab := dirs.loadAnchors(); len(ab.Proofs) != 1 || ab.Login != anchorBinding(account) {
		t.Fatalf("legacy plaintext anchors.json lost data during upgrade: %+v", ab)
	}
	if hb := dirs.loadBook(member); len(hb.Pools["Gemini"]) != 1 || hb.Pools["Gemini"][0].Input != 3.50 {
		t.Fatalf("legacy plaintext history.json lost data during upgrade: %+v", hb)
	}
	if qc, ok := dirs.readCachedQuota(member, account, quotaCacheTTL); !ok || qc.Raw != legacyQuota.Raw {
		t.Fatalf("legacy plaintext quota.json lost data during upgrade: ok=%v", ok)
	}

	// Verify all 4 files on disk are now encrypted (not plaintext JSON) and reload cleanly.
	for _, name := range []string{verifiedCallsFile, anchorFile, historyFile, quotaCacheFile} {
		raw, err := os.ReadFile(filepath.Join(dirs.data, name))
		if err != nil {
			t.Fatalf("read migrated %s: %v", name, err)
		}
		if json.Valid(raw) {
			t.Fatalf("migrated %s is still plaintext JSON on disk", name)
		}
	}
	if vc, ok := dirs.loadVerifiedCalls(); !ok || len(vc.Calls) != 1 {
		t.Fatalf("re-encrypted verified-calls.json failed reload: ok=%v len=%d", ok, len(vc.Calls))
	}
	if ab := dirs.loadAnchors(); len(ab.Proofs) != 1 {
		t.Fatalf("re-encrypted anchors.json failed reload: %+v", ab)
	}
	if hb := dirs.loadBook(member); len(hb.Pools["Gemini"]) != 1 {
		t.Fatalf("re-encrypted history.json failed reload: %+v", hb)
	}
	if qc, ok := dirs.readCachedQuota(member, account, quotaCacheTTL); !ok || qc.Raw == "" {
		t.Fatalf("re-encrypted quota.json failed reload: ok=%v", ok)
	}
}

func TestLayoutHonorsEnvOverridesWhileIsolatingTrustedDataDir(t *testing.T) {
	home := t.TempDir()
	customData := filepath.Join(t.TempDir(), "custom-data")
	if runtime.GOOS != "windows" {
		if realHome, err := os.UserHomeDir(); err == nil {
			if privateBase, err := os.MkdirTemp(realHome, ".agy-usage-layout-test-*"); err == nil {
				t.Cleanup(func() { _ = os.RemoveAll(privateBase) })
				_ = os.Chmod(privateBase, 0700)
				customData = filepath.Join(privateBase, "custom-data")
			}
		}
	}
	customConfig := filepath.Join(t.TempDir(), "custom-config")
	customCache := filepath.Join(t.TempDir(), "custom-cache")

	var expectedDefaultData string
	if runtime.GOOS == "windows" {
		localAppData := filepath.Join(home, "AppData", "Local")
		t.Setenv("USERPROFILE", home)
		t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
		t.Setenv("LOCALAPPDATA", localAppData)
		expectedDefaultData = filepath.Join(localAppData, "agy-family-usage")
	} else {
		t.Setenv("HOME", home)
		if runtime.GOOS == "darwin" {
			expectedDefaultData = filepath.Join(home, "Library", "Application Support", "agy-family-usage")
		} else {
			customXDGData := filepath.Join(t.TempDir(), "custom-xdg-data")
			t.Setenv("XDG_DATA_HOME", customXDGData)
			expectedDefaultData = filepath.Join(customXDGData, "agy-family-usage")
		}
	}
	t.Setenv("AGY_FAMILY_USAGE_DATA", customData)
	t.Setenv("XDG_CONFIG_HOME", customConfig)
	t.Setenv("XDG_CACHE_HOME", customCache)

	got, err := layout()
	if err != nil {
		t.Fatalf("layout() failed: %v", err)
	}
	if got.data != customData {
		t.Fatalf("layout() must honor AGY_FAMILY_USAGE_DATA: got %q want %q", got.data, customData)
	}
	if got.config != filepath.Join(customConfig, "magpie") {
		t.Fatalf("layout() must honor XDG_CONFIG_HOME: got %q want %q", got.config, filepath.Join(customConfig, "magpie"))
	}
	wantCache := filepath.Join(home, ".cache", "magpie")
	if got.cache != wantCache {
		t.Fatalf("layout() must ignore XDG_CACHE_HOME: got %q want %q", got.cache, wantCache)
	}
	if got.defaultData != expectedDefaultData || got.trustedDataDir() != expectedDefaultData {
		t.Fatalf("AGY_FAMILY_USAGE_DATA must not redirect defaultData/trustedDataDir: got (%q, %q) want %q",
			got.defaultData, got.trustedDataDir(), expectedDefaultData)
	}
}

func TestConflictAndForeignOwnerSuppressAndEvictPersistedCalls(t *testing.T) {
	t.Run("foreign-owner", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)

		const (
			foreignID = "resp-foreign-evict-001"
			goodID    = "resp-good-keep-000001"
		)
		// Pre-seed persisted ledger with both a previously persisted foreign call and a good call.
		if err := dirs.save(verifiedCallsFile, verifiedCallBook{
			Login: verifiedCallsBinding(account),
			Calls: map[string]call{
				foreignID: {
					ID:     foreignID,
					Model:  "gemini-4-carbon",
					At:     now.Add(-15 * time.Minute),
					tokens: tokens{Input: 200000, Output: 50000},
				},
				goodID: {
					ID:     goodID,
					Model:  "gemini-4-carbon",
					At:     now.Add(-10 * time.Minute),
					tokens: tokens{Input: 100000, Output: 20000},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// Write a foreign-account CLI log referencing foreignID and a .db step for it.
		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		logDir := filepath.Join(cli, "log")
		if err := os.MkdirAll(logDir, 0700); err != nil {
			t.Fatal(err)
		}
		foreignLog := "I1218 09:05:22.100000 100 server_oauth.go:1] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\n" +
			"I1218 09:05:23.100000 100 http_helpers.go:1] URL: https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: " + foreignID + "\n"
		if err := os.WriteFile(filepath.Join(logDir, "acp-server-20261218_090522-1001.log"), []byte(foreignLog), 0600); err != nil {
			t.Fatal(err)
		}
		writeStep(t, cli, "conv-foreign", foreignID, "gemini-4-carbon", now.Add(-15*time.Minute), tokens{Input: 200000, Output: 50000})

		since := now.Add(-time.Hour)
		live, skips, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if skips["foreign-owner"] == 0 || !rejectedIDs[foreignID] {
			t.Fatalf("expected foreign-owner skip and rejectedID for %s, got skips=%v rejected=%v", foreignID, skips, rejectedIDs)
		}
		if _, leaked := live[foreignID]; leaked {
			t.Fatalf("foreign-owner call leaked into live calls: %+v", live)
		}

		ro := dirs.mergeVerifiedCallsReadOnly(account, live, rejectedIDs, since, now)
		if _, resurrected := ro[foreignID]; resurrected {
			t.Fatalf("read-only merge resurrected foreign-owner call %s", foreignID)
		}
		if _, ok := ro[goodID]; !ok {
			t.Fatalf("read-only merge dropped legitimate persisted call %s", goodID)
		}

		merged := dirs.mergeAndPersistVerifiedCalls(account, live, rejectedIDs, since, now)
		if _, resurrected := merged[foreignID]; resurrected {
			t.Fatalf("mergeAndPersistVerifiedCalls resurrected foreign-owner call %s", foreignID)
		}
		if _, ok := merged[goodID]; !ok {
			t.Fatalf("mergeAndPersistVerifiedCalls dropped legitimate call %s", goodID)
		}

		book, loaded := dirs.loadVerifiedCalls()
		if !loaded {
			t.Fatal("expected persisted verified-calls ledger after eviction")
		}
		if _, stillPersisted := book.Calls[foreignID]; stillPersisted {
			t.Fatalf("foreign-owner call %s was not removed from persisted ledger", foreignID)
		}
		if _, ok := book.Calls[goodID]; !ok {
			t.Fatalf("legitimate call %s missing from persisted ledger", goodID)
		}
	})

	t.Run("conflicting-duplicate", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)

		const (
			conflictID = "resp-conflict-evict-01"
			goodID     = "resp-good-keep-000002"
		)
		if err := dirs.save(verifiedCallsFile, verifiedCallBook{
			Login: verifiedCallsBinding(account),
			Calls: map[string]call{
				conflictID: {
					ID:     conflictID,
					Model:  "gemini-4-carbon",
					At:     now.Add(-12 * time.Minute),
					tokens: tokens{Input: 100000, Output: 20000},
				},
				goodID: {
					ID:     goodID,
					Model:  "gemini-4-carbon",
					At:     now.Add(-8 * time.Minute),
					tokens: tokens{Input: 150000, Output: 30000},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
		writeLog(t, cli, account, conflictID, goodID)
		// Two .db files with conflicting token counts for the same ResponseID.
		writeStep(t, cli, "conv-dup-1", conflictID, "gemini-4-carbon", now.Add(-12*time.Minute), tokens{Input: 100000, Output: 20000})
		writeStep(t, cli, "conv-dup-2", conflictID, "gemini-4-carbon", now.Add(-12*time.Minute), tokens{Input: 999999, Output: 20000})
		writeStep(t, cli, "conv-good", goodID, "gemini-4-carbon", now.Add(-8*time.Minute), tokens{Input: 150000, Output: 30000})

		since := now.Add(-time.Hour)
		live, skips, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
		if skips["conflicting-duplicate"] == 0 || !rejectedIDs[conflictID] {
			t.Fatalf("expected conflicting-duplicate skip and rejectedID for %s, got skips=%v rejected=%v", conflictID, skips, rejectedIDs)
		}
		if _, leaked := live[conflictID]; leaked {
			t.Fatalf("conflicting duplicate leaked into live calls: %+v", live)
		}

		merged := dirs.mergeAndPersistVerifiedCalls(account, live, rejectedIDs, since, now)
		if _, resurrected := merged[conflictID]; resurrected {
			t.Fatalf("mergeAndPersistVerifiedCalls resurrected conflicting duplicate %s", conflictID)
		}
		if _, ok := merged[goodID]; !ok {
			t.Fatalf("mergeAndPersistVerifiedCalls dropped legitimate call %s", goodID)
		}

		book, loaded := dirs.loadVerifiedCalls()
		if !loaded {
			t.Fatal("expected persisted verified-calls ledger after conflict eviction")
		}
		if _, stillPersisted := book.Calls[conflictID]; stillPersisted {
			t.Fatalf("conflicting duplicate %s was not removed from persisted ledger", conflictID)
		}
		if _, ok := book.Calls[goodID]; !ok {
			t.Fatalf("legitimate call %s missing from persisted ledger", goodID)
		}
	})
}

func TestActiveCLILogValidFalseDoesNotEvictVerifiedCalls(t *testing.T) {
	cases := []struct {
		name           string
		logBody        string
		expectLive     bool
		expectEviction bool
	}{
		{
			name: "partial trailing line at EOF",
			logBody: "I1218 09:05:22.100000 100 server_oauth.go:1] applyAuthResult: email=" + account + ", authMethod=consumer, quotaProject=\n" +
				"I1218 09:05:23.100000 100 http_helpers.go:1] URL: https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: resp-active-keep-0001\n" +
				"I1218 09:05:24.100000 100 http_helpers.go:1] partial-write-in-progress",
			expectLive:     true,
			expectEviction: false,
		},
		{
			name:           "missing applyAuthResult line",
			logBody:        "I1218 09:05:23.100000 100 http_helpers.go:1] URL: https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: resp-active-keep-0001\n",
			expectLive:     false,
			expectEviction: false,
		},
		{
			name: "foreign auth conflict even with partial trailing line",
			logBody: "I1218 09:05:22.100000 100 server_oauth.go:1] applyAuthResult: email=other@example.invalid, authMethod=consumer, quotaProject=\n" +
				"I1218 09:05:23.100000 100 http_helpers.go:1] URL: https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: t1 ResponseID: resp-active-keep-0001\n" +
				"I1218 09:05:24.100000 100 partial-line",
			expectLive:     false,
			expectEviction: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			dirs := testPaths(t)
			stubIdentity(t, account)

			const targetID = "resp-active-keep-0001"
			if err := dirs.save(verifiedCallsFile, verifiedCallBook{
				Login: verifiedCallsBinding(account),
				Calls: map[string]call{
					targetID: {
						ID:     targetID,
						Model:  "gemini-4-carbon",
						At:     now.Add(-10 * time.Minute),
						tokens: tokens{Input: 120000, Output: 30000},
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
			logDir := filepath.Join(cli, "log")
			if err := os.MkdirAll(logDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(logDir, "acp-server-20261218_090522-2001.log"), []byte(tc.logBody), 0600); err != nil {
				t.Fatal(err)
			}
			writeStep(t, cli, "conv-active", targetID, "gemini-4-carbon", now.Add(-10*time.Minute), tokens{Input: 120000, Output: 30000})

			since := now.Add(-time.Hour)
			live, _, rejectedIDs := dirs.evidenceWithConflicts(t.Context(), scope{CLI: true}, account, anchorBook{}, since, now)
			if (len(live) > 0) != tc.expectLive {
				t.Fatalf("live calls count=%d, want expectLive=%v: %+v", len(live), tc.expectLive, live)
			}
			if rejectedIDs[targetID] != tc.expectEviction {
				t.Fatalf("rejectedIDs[%s] = %v, want %v", targetID, rejectedIDs[targetID], tc.expectEviction)
			}

			merged := dirs.mergeAndPersistVerifiedCalls(account, live, rejectedIDs, since, now)
			_, presentInMerged := merged[targetID]
			if presentInMerged == tc.expectEviction {
				t.Fatalf("merged[%s] present=%v, expectEviction=%v", targetID, presentInMerged, tc.expectEviction)
			}

			book, loaded := dirs.loadVerifiedCalls()
			if !loaded {
				t.Fatal("expected verified-calls.json to remain loadable")
			}
			_, stillPersisted := book.Calls[targetID]
			if stillPersisted == tc.expectEviction {
				t.Fatalf("persisted[%s] present=%v, expectEviction=%v", targetID, stillPersisted, tc.expectEviction)
			}
		})
	}
}

func TestVerifyGatePreventsPersistingAnchorsAndVerifiedCallsOnRejection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	writeDesktopProfile(t, dirs, account)

	family := newFakeFamily(now)
	var checkCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/check" && r.Method == http.MethodPost {
			// Let the initial verify() succeed, then reject the final verify() before upload
			// with a transient error (500 -> offline) so stop() is not triggered and we can
			// directly assert anchors.json and verified-calls.json were never written.
			if checkCount.Add(1) >= 2 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		family.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	invite := server.URL + "#" + family.secret + family.permit.Code
	if st, err := dirs.join(invite, scope{CLI: true, Desktop: true}); err != nil || st.State != "waiting" {
		t.Fatalf("join failed: %v %+v", err, st)
	}
	cacheQuota(t, dirs, now)

	cli := filepath.Join(dirs.home, ".gemini", "antigravity-cli")
	writeLog(t, cli, account, "resp-gate-cli-000001")
	writeStep(t, cli, "conv-gate-cli", "resp-gate-cli-000001", "gemini-4-carbon", now.Add(-10*time.Minute), tokens{Input: 200000, Output: 50000})

	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	tDesk := now.Add(-6 * time.Minute)
	writeDesktopLog(t, dirs, desktopResponseLine(tDesk.Add(200*time.Millisecond), "resp-gate-desk-00001"))
	writeStep(t, desktop, "conv-gate-desk", "resp-gate-desk-00001", "gemini-4-carbon", tDesk, tokens{Input: 200000, Output: 50000})

	st := dirs.syncRun(true)
	if st.State != "offline" {
		t.Fatalf("expected syncRun to fail at final verify() with offline, got %+v", st)
	}
	if len(family.uploads) != 0 {
		t.Fatalf("expected 0 uploads when verify() fails, got %d", len(family.uploads))
	}
	if _, err := os.Stat(filepath.Join(dirs.data, anchorFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("anchors.json was written before verify() succeeded: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs.data, verifiedCallsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verified-calls.json was written before verify() succeeded: err=%v", err)
	}
}

func TestObservedAmountRejectsInvalidValues(t *testing.T) {
	validCurrent := amount{Input: 1.5, Output: 2.5, Cache: 0.5, InputTokens: 1000, OutputTokens: 500, CacheTokens: 200}
	validHigher := amount{Input: 3.0, Output: 4.0, Cache: 1.0, InputTokens: 2000, OutputTokens: 1000, CacheTokens: 400}

	if got := observedAmount(validCurrent, validHigher); got.total() != validHigher.total() {
		t.Fatalf("expected valid higher saved amount to win: got %+v", got)
	}

	invalidCases := map[string]amount{
		"negative input":     {Input: -0.01, Output: 10},
		"negative output":    {Input: 10, Output: -1},
		"negative cache":     {Input: 10, Cache: -0.5},
		"negative unpriced":  {Input: 10, Unpriced: -1},
		"negative tokens":    {Input: 10, InputTokens: -5},
		"NaN input":          {Input: math.NaN(), Output: 10},
		"NaN output":         {Output: math.NaN()},
		"NaN cache":          {Cache: math.NaN()},
		"+Inf input":         {Input: math.Inf(1)},
		"-Inf output":        {Output: math.Inf(-1)},
		"oversized USD":      {Input: maxCachedAmountUSD + 1},
		"oversized sum":      {Input: maxCachedAmountUSD * 0.6, Output: maxCachedAmountUSD * 0.6},
		"oversized unpriced": {Input: 10, Unpriced: maxCachedUnpriced + 1},
		"invalid nested":     {Input: 10, Models: []modelAmount{{Model: "gemini-4-carbon", amount: amount{Input: -1}}}},
	}
	for name, bad := range invalidCases {
		t.Run(name, func(t *testing.T) {
			if got := observedAmount(validCurrent, bad); got.total() != validCurrent.total() {
				t.Fatalf("observedAmount adopted invalid saved %s: got %+v", name, got)
			}
			if got := observedAmount(bad, validCurrent); got.total() != validCurrent.total() {
				t.Fatalf("observedAmount adopted invalid current %s: got %+v", name, got)
			}
			if got := observedAmount(bad, bad); got.total() != 0 || got.Unpriced != 0 {
				t.Fatalf("observedAmount with both invalid (%s) did not return zero: got %+v", name, got)
			}
		})
	}
}

func TestLoadBookRejectsInvalidCachedAmounts(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	grant := testPermit(now)
	member := membership{redemption: redemption{Permit: grant, Upload: strings.Repeat("d", 64)}}
	binding := digest(member.Upload)
	winStart := now.Add(-2 * time.Hour).UnixMilli()
	winEnd := now.Add(-time.Hour).UnixMilli()

	badBooks := map[string]bookFile{
		"negative input": {
			Binding: binding,
			Pools: map[string][]bookWindow{
				"Gemini": {{Start: winStart, End: winEnd, amount: amount{Input: -5, Output: 20}}},
			},
		},
		"oversized amount": {
			Binding: binding,
			Pools: map[string][]bookWindow{
				"Gemini": {{Start: winStart, End: winEnd, amount: amount{Input: 1e9}}},
			},
		},
		"negative unpriced": {
			Binding: binding,
			Pools: map[string][]bookWindow{
				"Gemini": {{Start: winStart, End: winEnd, amount: amount{Input: 5, Unpriced: -2}}},
			},
		},
		"negative tokens": {
			Binding: binding,
			Pools: map[string][]bookWindow{
				"Gemini": {{Start: winStart, End: winEnd, amount: amount{Input: 5, OutputTokens: -10}}},
			},
		},
		"invalid model amount": {
			Binding: binding,
			Pools: map[string][]bookWindow{
				"Gemini": {{Start: winStart, End: winEnd, amount: amount{
					Input:  5,
					Models: []modelAmount{{Model: "gemini-4-carbon", amount: amount{Input: 1e8}}},
				}}},
			},
		},
	}

	for name, bad := range badBooks {
		t.Run(name, func(t *testing.T) {
			if err := dirs.save(historyFile, &bad); err != nil {
				t.Fatalf("seed history.json: %v", err)
			}
			loaded := dirs.loadBook(member)
			if len(loaded.Pools) != 0 {
				t.Fatalf("loadBook accepted invalid cached history (%s): %+v", name, loaded.Pools)
			}
		})
	}

	// Non-JSON NaN/Infinity payload in history.json must also fail closed.
	t.Run("raw NaN and Inf JSON", func(t *testing.T) {
		raw := `{"binding":"` + binding + `","pools":{"Gemini":[{"Start":1,"End":2,"input":NaN,"output":Infinity,"cache":0,"unpriced":0,"incomplete":false}]}}`
		if err := os.WriteFile(filepath.Join(dirs.data, historyFile), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		loaded := dirs.loadBook(member)
		if len(loaded.Pools) != 0 {
			t.Fatalf("loadBook accepted NaN/Infinity JSON: %+v", loaded.Pools)
		}
	})
}
