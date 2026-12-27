package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testAttestMember(serverURL string) membership {
	now := time.Now().UnixMilli()
	return membership{
		Server: serverURL,
		redemption: redemption{
			Upload: strings.Repeat("a", 64),
			Permit: permit{
				Salt:  strings.Repeat("b", 64),
				Code:  "0123456789abcdef",
				From:  now - week,
				Until: now + week,
			},
		},
	}
}

func testIntegrityReport() integrityReport {
	return integrityReport{
		Version:      "0.4.21",
		Platform:     "windows-amd64",
		BinaryHash:   strings.Repeat("1", 64),
		ManifestHash: strings.Repeat("2", 64),
		ManifestSig:  strings.Repeat("3", 128),
		ManifestOK:   true,
	}
}

func verifyAttestHeadersOnServer(r *http.Request, body []byte, member membership, rep integrityReport, expectedNonce, sessionSalt string) bool {
	if r.Header.Get(hdrAttestVersion) != attestProtocolVersion {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get(hdrAttestTimestamp)), 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	gotNonce := strings.TrimSpace(r.Header.Get(hdrAttestNonce))
	if gotNonce != expectedNonce {
		return false
	}
	wantBodyHash, wantSig := signAttestRequest(r.Method, r.URL.Path, ts, gotNonce, body, member.Upload, member.Permit, rep, sessionSalt)
	if r.Header.Get(hdrAttestBodySHA256) != wantBodyHash {
		return false
	}
	return hmac.Equal([]byte(r.Header.Get(hdrAttestSig)), []byte(wantSig))
}

func TestAttestChallengeCacheParsingExpiryAndOneTimeConsumption(t *testing.T) {
	clearChallengeCache()
	t.Cleanup(clearChallengeCache)

	baseNow := time.Unix(1766665000, 0).UTC()

	// 1. Unix seconds and milliseconds normalization.
	if got := normalizeChallengeExpiry(1766665300); !got.Equal(time.Unix(1766665300, 0).UTC()) {
		t.Fatalf("expected seconds expiry, got %v", got)
	}
	if got := normalizeChallengeExpiry(1766665300_000); !got.Equal(time.Unix(1766665300, 0).UTC()) {
		t.Fatalf("expected millis expiry, got %v", got)
	}
	if got := normalizeChallengeExpiry(0); !got.IsZero() {
		t.Fatalf("expected zero expiry for 0, got %v", got)
	}

	// 2. Parse challenge + expiry + salt from HTTP headers.
	hdr := http.Header{}
	hdr.Set(hdrChallenge, "nonce-header-1")
	hdr.Set(hdrChallengeExpires, strconv.FormatInt(baseNow.Add(3*time.Minute).Unix(), 10))
	hdr.Set(hdrChallengeSalt, "salt-abc")
	nonce, exp, salt := parseChallengeHeaders(hdr)
	if nonce != "nonce-header-1" || salt != "salt-abc" || !exp.Equal(baseNow.Add(3*time.Minute)) {
		t.Fatalf("unexpected parsed headers: nonce=%q exp=%v salt=%q", nonce, exp, salt)
	}

	// 3. Store & consume once (second take returns empty nonce but preserves session salt).
	sessionKey := "session-1"
	storeChallenge(sessionKey, nonce, exp, salt, baseNow)
	gotNonce, gotSalt := takeChallenge(sessionKey, baseNow.Add(10*time.Second))
	if gotNonce != "nonce-header-1" || gotSalt != "salt-abc" {
		t.Fatalf("first take mismatch: nonce=%q salt=%q", gotNonce, gotSalt)
	}
	gotNonce2, gotSalt2 := takeChallenge(sessionKey, baseNow.Add(11*time.Second))
	if gotNonce2 != "" || gotSalt2 != "salt-abc" {
		t.Fatalf("second take must consume nonce while keeping salt: nonce=%q salt=%q", gotNonce2, gotSalt2)
	}

	// 4. Expired challenge is not returned.
	storeChallenge(sessionKey, "nonce-expiring", baseNow.Add(30*time.Second), "", baseNow)
	expiredNonce, preservedSalt := takeChallenge(sessionKey, baseNow.Add(31*time.Second))
	if expiredNonce != "" || preservedSalt != "salt-abc" {
		t.Fatalf("expected expired nonce to be dropped, got nonce=%q salt=%q", expiredNonce, preservedSalt)
	}

	// 5. Excessively long server expiry is clamped to maxChallengeTTL (5m).
	storeChallenge(sessionKey, "nonce-clamped", baseNow.Add(2*time.Hour), "", baseNow)
	peeked := peekChallenge(sessionKey)
	if !peeked.ExpiresAt.Equal(baseNow.Add(maxChallengeTTL)) {
		t.Fatalf("expected expiry clamped to %v, got %v", baseNow.Add(maxChallengeTTL), peeked.ExpiresAt)
	}
}

func TestAttestCanonicalSigningAndSingleByteTamperDetection(t *testing.T) {
	rep := testIntegrityReport()
	member := testAttestMember("http://127.0.0.1:9999")
	fixedNow := time.Unix(1766665561, 0).UTC()
	body := []byte(`{"basis":"agy-bound-week-usd-v3","at":1766665561000,"windows":[]}`)

	hdrs := rep.attestHeaders(http.MethodPost, "/v1/usage", body, member.Upload, member.Permit, "nonce-xyz", "salt-1", fixedNow)

	// Static headers are still present alongside dynamic attestation headers.
	if hdrs[hdrClientVersion] != rep.Version || hdrs[hdrClientHash] != rep.BinaryHash ||
		hdrs[hdrClientManifestHash] != rep.ManifestHash || hdrs[hdrClientManifestSig] != rep.ManifestSig {
		t.Fatalf("missing static metadata headers: %+v", hdrs)
	}
	if hdrs[hdrAttestVersion] != "v1" || hdrs[hdrAttestTimestamp] != "1766665561" || hdrs[hdrAttestNonce] != "nonce-xyz" {
		t.Fatalf("unexpected dynamic attestation headers: %+v", hdrs)
	}
	if len(hdrs[hdrAttestBodySHA256]) != 64 || len(hdrs[hdrAttestSig]) != 64 {
		t.Fatalf("expected 64-char hex digests, got body=%q sig=%q", hdrs[hdrAttestBodySHA256], hdrs[hdrAttestSig])
	}

	// Canonical string includes all required fields.
	canonical := attestCanonicalString(http.MethodPost, "/v1/usage", fixedNow.Unix(), "nonce-xyz", rep, hdrs[hdrAttestBodySHA256])
	for _, part := range []string{
		"agy-family-usage/attest/v1",
		"v1",
		"POST",
		"/v1/usage",
		"1766665561",
		"nonce-xyz",
		rep.BinaryHash,
		rep.ManifestHash,
		hdrs[hdrAttestBodySHA256],
	} {
		if !strings.Contains(canonical, part) {
			t.Fatalf("canonical string missing %q: %q", part, canonical)
		}
	}

	// Single-byte body tampering MUST change both body digest and signature.
	tamperedBody := append([]byte(nil), body...)
	tamperedBody[len(tamperedBody)-2] = ' ' // change "[]" -> "[ ]" (or flip a digit)
	tamperedBody = []byte(`{"basis":"agy-bound-week-usd-v3","at":1766665561001,"windows":[]}`)
	tamperedHdrs := rep.attestHeaders(http.MethodPost, "/v1/usage", tamperedBody, member.Upload, member.Permit, "nonce-xyz", "salt-1", fixedNow)
	if tamperedHdrs[hdrAttestBodySHA256] == hdrs[hdrAttestBodySHA256] {
		t.Fatal("single-byte body tamper did not change body SHA-256")
	}
	if tamperedHdrs[hdrAttestSig] == hdrs[hdrAttestSig] {
		t.Fatal("single-byte body tamper did not change attestation signature")
	}

	// Changing path, nonce, timestamp, or session salt MUST change signature.
	diffPath := rep.attestHeaders(http.MethodPost, "/v1/check", body, member.Upload, member.Permit, "nonce-xyz", "salt-1", fixedNow)
	diffNonce := rep.attestHeaders(http.MethodPost, "/v1/usage", body, member.Upload, member.Permit, "nonce-other", "salt-1", fixedNow)
	diffTime := rep.attestHeaders(http.MethodPost, "/v1/usage", body, member.Upload, member.Permit, "nonce-xyz", "salt-1", fixedNow.Add(time.Second))
	diffSalt := rep.attestHeaders(http.MethodPost, "/v1/usage", body, member.Upload, member.Permit, "nonce-xyz", "salt-2", fixedNow)
	for name, other := range map[string]map[string]string{
		"path":      diffPath,
		"nonce":     diffNonce,
		"timestamp": diffTime,
		"salt":      diffSalt,
	} {
		if other[hdrAttestSig] == hdrs[hdrAttestSig] {
			t.Fatalf("changing %s did not change attestation signature", name)
		}
	}
}

func TestAttestEndToEndChallengeResponseAndStaticReplayBlocked(t *testing.T) {
	clearChallengeCache()
	t.Cleanup(clearChallengeCache)

	rep := testIntegrityReport()
	prevIntegrity := integrityOverride
	integrityOverride = func() integrityReport { return rep }
	t.Cleanup(func() { integrityOverride = prevIntegrity })

	var mu sync.Mutex
	activeNonce := ""
	consumed := map[string]bool{}
	nonceSeq := 0
	const sessionSalt = "server-salt-v1"

	issueNonce := func() string {
		nonceSeq++
		n := "srv-nonce-" + strconv.Itoa(nonceSeq)
		activeNonce = n
		return n
	}

	var member membership
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/v1/policy":
			// First /v1/policy may arrive without a nonce; server issues nonce in JSON body.
			next := issueNonce()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(clientPolicy{
				IntervalSeconds:    300,
				UploadAllowed:      true,
				Challenge:          next,
				ChallengeExpiresAt: time.Now().Add(3 * time.Minute).Unix(),
				ChallengeKeySalt:   sessionSalt,
			})
		case "/v1/check":
			gotNonce := strings.TrimSpace(r.Header.Get(hdrAttestNonce))
			if gotNonce == "" || gotNonce != activeNonce || consumed[gotNonce] {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, gotNonce, sessionSalt) {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			consumed[gotNonce] = true
			next := issueNonce()
			w.Header().Set(hdrChallenge, next)
			w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(member.Permit)
		case "/v1/usage":
			gotNonce := strings.TrimSpace(r.Header.Get(hdrAttestNonce))
			if gotNonce == "" || gotNonce != activeNonce || consumed[gotNonce] {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, gotNonce, sessionSalt) {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			consumed[gotNonce] = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	member = testAttestMember(srv.URL)
	ctx := context.Background()

	// 1. /v1/policy obtains challenge N1 + session salt in JSON body.
	pol, err := member.policy(ctx, clientKind, rep.Version, "sent")
	if err != nil || pol.Challenge != "srv-nonce-1" {
		t.Fatalf("policy failed: err=%v pol=%+v", err, pol)
	}

	// 2. /v1/check consumes N1 and receives N2 via response header.
	if err := member.check(ctx); err != nil {
		t.Fatalf("check with challenge N1 failed: %v", err)
	}

	// 3. /v1/usage consumes N2 and succeeds.
	snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
	if err := member.post(ctx, "/v1/usage", member.Upload, &snap, nil); err != nil {
		t.Fatalf("usage upload with challenge N2 failed: %v", err)
	}

	// 4. Static-header replay script without fresh nonce/signature is rejected with HTTP 403.
	replayReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/usage", strings.NewReader(`{"basis":"agy-bound-week-usd-v3","at":1,"windows":[]}`))
	replayReq.Header.Set("Authorization", "Bearer "+member.Upload)
	for k, v := range rep.headers() {
		replayReq.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(hdrIntegrityResult) != "rejected" {
		t.Fatalf("expected 403 rejected for static-header replay, got %d hdr=%q", resp.StatusCode, resp.Header.Get(hdrIntegrityResult))
	}
}

func TestAttestChallengeExpiredAutoRetryOnce(t *testing.T) {
	t.Run("409 with fresh challenge header retries once and succeeds", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		var usageCalls atomic.Int32
		var member membership
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/v1/usage" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			call := usageCalls.Add(1)
			if call == 1 {
				w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
				w.Header().Set(hdrChallenge, "fresh-nonce-from-409")
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.WriteHeader(http.StatusConflict)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, "fresh-nonce-from-409", "") {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		storeChallenge(member.sessionCacheKey(), "stale-nonce", time.Now().Add(time.Minute), "", time.Now())

		snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
		if err := member.post(context.Background(), "/v1/usage", member.Upload, &snap, nil); err != nil {
			t.Fatalf("expected auto-retry to succeed, got %v", err)
		}
		if got := usageCalls.Load(); got != 2 {
			t.Fatalf("expected exactly 2 /v1/usage attempts (1 initial + 1 retry), got %d", got)
		}
	})

	t.Run("403 challenge-expired without header refreshes via /v1/policy and retries once", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		var policyCalls, usageCalls atomic.Int32
		var member membership
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			switch r.URL.Path {
			case "/v1/policy":
				policyCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(clientPolicy{
					IntervalSeconds:    300,
					UploadAllowed:      true,
					Challenge:          "fresh-nonce-from-policy",
					ChallengeExpiresAt: time.Now().Add(3 * time.Minute).Unix(),
				})
			case "/v1/usage":
				call := usageCalls.Add(1)
				if call == 1 {
					w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !verifyAttestHeadersOnServer(r, body, member, rep, "fresh-nonce-from-policy", "") {
					w.Header().Set(hdrIntegrityResult, "rejected")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
		if err := member.post(context.Background(), "/v1/usage", member.Upload, &snap, nil); err != nil {
			t.Fatalf("expected /v1/policy refresh + retry to succeed, got %v", err)
		}
		if policyCalls.Load() != 1 || usageCalls.Load() != 2 {
			t.Fatalf("expected 1 policy refresh and 2 usage calls, got policy=%d usage=%d", policyCalls.Load(), usageCalls.Load())
		}
	})

	t.Run("persistent challenge expiration stops after at most one retry without returning denied", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		var usageCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			usageCalls.Add(1)
			w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
			w.Header().Set(hdrChallenge, "always-expired-nonce")
			w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
			w.WriteHeader(http.StatusConflict)
		}))
		t.Cleanup(srv.Close)

		member := testAttestMember(srv.URL)
		snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
		err := member.post(context.Background(), "/v1/usage", member.Upload, &snap, nil)
		if !errors.Is(err, integrityRejected) {
			t.Fatalf("expected integrityRejected (not denied) after exhausted retry, got %v", err)
		}
		if errors.Is(err, denied) {
			t.Fatal("challenge expiration must NEVER return denied")
		}
		if got := usageCalls.Load(); got != 2 {
			t.Fatalf("expected at most 1 retry (2 total calls), got %d", got)
		}
	})

	t.Run("non-challenge 409 without X-Magpie-Integrity header does not retry", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		rep := testIntegrityReport()
		prevIntegrity := integrityOverride
		integrityOverride = func() integrityReport { return rep }
		t.Cleanup(func() { integrityOverride = prevIntegrity })

		var usageCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			usageCalls.Add(1)
			w.WriteHeader(http.StatusConflict)
		}))
		t.Cleanup(srv.Close)

		member := testAttestMember(srv.URL)
		snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
		err := member.post(context.Background(), "/v1/usage", member.Upload, &snap, nil)
		if !errors.Is(err, offline) {
			t.Fatalf("expected offline for non-challenge 409, got %v", err)
		}
		if got := usageCalls.Load(); got != 1 {
			t.Fatalf("expected no retry on non-challenge 409 (1 call), got %d", got)
		}
	})
}

func TestAttestLegacyServerWithoutChallengeRemainsCompatible(t *testing.T) {
	clearChallengeCache()
	t.Cleanup(clearChallengeCache)

	rep := testIntegrityReport()
	prevIntegrity := integrityOverride
	integrityOverride = func() integrityReport { return rep }
	t.Cleanup(func() { integrityOverride = prevIntegrity })

	var member membership
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Legacy server ignores X-Magpie-Attest-* headers and returns no challenge fields or headers.
		if r.Header.Get(hdrClientVersion) != rep.Version || r.Header.Get(hdrClientHash) != rep.BinaryHash {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/policy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"intervalSeconds":300,"uploadAllowed":true}`))
		case "/v1/check":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(member.Permit)
		case "/v1/usage":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	member = testAttestMember(srv.URL)
	ctx := context.Background()

	pol, err := member.policy(ctx, clientKind, rep.Version, "sent")
	if err != nil || pol.IntervalSeconds != 300 || !pol.UploadAllowed || pol.Challenge != "" {
		t.Fatalf("legacy /v1/policy failed: err=%v pol=%+v", err, pol)
	}
	if err := member.check(ctx); err != nil {
		t.Fatalf("legacy /v1/check failed: %v", err)
	}
	snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
	if err := member.post(ctx, "/v1/usage", member.Upload, &snap, nil); err != nil {
		t.Fatalf("legacy /v1/usage failed: %v", err)
	}
}

func TestAttestRedeemNegotiatesSessionSaltAndChallenge(t *testing.T) {
	clearChallengeCache()
	t.Cleanup(clearChallengeCache)

	const login = "member@example.com"
	secret := strings.Repeat("c", 64)
	salt := digest(secret)
	code := proof(salt, login)[:16]
	invite := secret + code
	now := time.Now().UnixMilli()
	issued := redemption{
		Upload: strings.Repeat("d", 64),
		Permit: permit{
			Salt:  salt,
			Code:  code,
			From:  now - time.Hour.Milliseconds(),
			Until: now + week,
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/redeem" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(hdrChallengeSalt, "redeem-session-salt-42")
		w.Header().Set(hdrChallenge, "redeem-initial-nonce")
		w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(4*time.Minute).Unix(), 10))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(issued)
	}))
	t.Cleanup(srv.Close)

	member := membership{Server: srv.URL}
	if err := member.redeem(context.Background(), invite, login); err != nil {
		t.Fatalf("redeem failed: %v", err)
	}
	if member.SessionSalt != "redeem-session-salt-42" {
		t.Fatalf("expected SessionSalt negotiated during redeem, got %q", member.SessionSalt)
	}
	nonce, cachedSalt := takeChallenge(member.sessionCacheKey(), time.Now())
	if nonce != "redeem-initial-nonce" || cachedSalt != "redeem-session-salt-42" {
		t.Fatalf("expected redeem challenge & salt cached, got nonce=%q salt=%q", nonce, cachedSalt)
	}
}

func TestAttestSaltBindingDoesNotFallbackToStalePersistedSalt(t *testing.T) {
	rep := testIntegrityReport()
	prevIntegrity := integrityOverride
	integrityOverride = func() integrityReport { return rep }
	t.Cleanup(func() { integrityOverride = prevIntegrity })

	t.Run("cached saltless challenge does not fall back to stale member.SessionSalt", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		var member membership
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if !verifyAttestHeadersOnServer(r, body, member, rep, "saltless-nonce-1", "") {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(member.Permit)
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		member.SessionSalt = "stale-redeem-salt-from-disk"
		storeChallenge(member.sessionCacheKey(), "saltless-nonce-1", time.Now().Add(time.Minute), "", time.Now())

		if err := member.check(context.Background()); err != nil {
			t.Fatalf("expected saltless challenge to sign with empty salt instead of stale SessionSalt, got %v", err)
		}
	})

	t.Run("cold start without cached nonce triggers 409 and retries with saltless challenge", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		var calls atomic.Int32
		var member membership
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if calls.Add(1) == 1 {
				if gotNonce := strings.TrimSpace(r.Header.Get(hdrAttestNonce)); gotNonce != "" {
					t.Errorf("first cold-start hop should have empty nonce, got %q", gotNonce)
				}
				if !verifyAttestHeadersOnServer(r, body, member, rep, "", "") {
					t.Errorf("first cold-start hop should sign without stale persisted salt")
				}
				w.Header().Set(hdrIntegrityResult, integrityChallengeRequired)
				w.Header().Set(hdrChallenge, "server-restarted-saltless-nonce")
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.WriteHeader(http.StatusConflict)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, "server-restarted-saltless-nonce", "") {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(member.Permit)
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		member.SessionSalt = "stale-redeem-salt-from-disk"
		if err := member.check(context.Background()); err != nil {
			t.Fatalf("expected 409 auto-retry with saltless challenge to succeed, got %v", err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected 2 attempts (1 cold + 1 retry), got %d", got)
		}
	})

	t.Run("409 returning saltless nonce clears stale in-memory salt", func(t *testing.T) {
		clearChallengeCache()
		t.Cleanup(clearChallengeCache)

		var calls atomic.Int32
		var member membership
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if calls.Add(1) == 1 {
				w.Header().Set(hdrIntegrityResult, integrityChallengeExpired)
				w.Header().Set(hdrChallenge, "restarted-empty-salt-nonce")
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.WriteHeader(http.StatusConflict)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, "restarted-empty-salt-nonce", "") {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)

		member = testAttestMember(srv.URL)
		member.SessionSalt = "stale-persisted-salt"
		storeChallenge(member.sessionCacheKey(), "old-nonce", time.Now().Add(time.Minute), "old-in-memory-salt", time.Now())

		snap := snapshot{Basis: basis, At: time.Now().UnixMilli()}
		if err := member.post(context.Background(), "/v1/usage", member.Upload, &snap, nil); err != nil {
			t.Fatalf("expected 409 saltless retry to clear stale in-memory salt and succeed, got %v", err)
		}
	})
}

func TestAttestSessionSaltPersistedAndCrossProcessSynced(t *testing.T) {
	clearChallengeCache()
	t.Cleanup(clearChallengeCache)

	rep := testIntegrityReport()
	prevIntegrity := integrityOverride
	integrityOverride = func() integrityReport { return rep }
	t.Cleanup(func() { integrityOverride = prevIntegrity })

	dataDir := t.TempDir()
	testDirs := paths{data: dataDir, defaultData: dataDir}
	prevLayout := sessionSaltLayout
	sessionSaltLayout = func() (paths, error) { return testDirs, nil }
	t.Cleanup(func() { sessionSaltLayout = prevLayout })

	const login = "member@example.com"
	prevIdentity := identitySource
	identitySource = func() string { return login }
	t.Cleanup(func() { identitySource = prevIdentity })

	var mu sync.Mutex
	currentSalt := "rotated-salt-after-restart-1"
	activeNonce := ""
	nonceSeq := 0
	issueNonce := func() string {
		nonceSeq++
		activeNonce = "srv-nonce-" + strconv.Itoa(nonceSeq)
		return activeNonce
	}

	var member membership
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/v1/check":
			gotNonce := strings.TrimSpace(r.Header.Get(hdrAttestNonce))
			if gotNonce == "" || gotNonce != activeNonce {
				next := issueNonce()
				w.Header().Set(hdrIntegrityResult, integrityChallengeRequired)
				w.Header().Set(hdrChallenge, next)
				w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
				w.Header().Set(hdrChallengeSalt, currentSalt)
				w.WriteHeader(http.StatusConflict)
				return
			}
			if !verifyAttestHeadersOnServer(r, body, member, rep, gotNonce, currentSalt) {
				w.Header().Set(hdrIntegrityResult, "rejected")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next := issueNonce()
			w.Header().Set(hdrChallenge, next)
			w.Header().Set(hdrChallengeExpires, strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(member.Permit)
		case "/v1/policy":
			currentSalt = "rotated-salt-from-policy-2"
			next := issueNonce()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(clientPolicy{
				IntervalSeconds:    300,
				UploadAllowed:      true,
				Challenge:          next,
				ChallengeExpiresAt: time.Now().Add(3 * time.Minute).Unix(),
				ChallengeKeySalt:   currentSalt,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	nowMS := time.Now().UnixMilli()
	salt := digest(strings.Repeat("e", 64))
	code := proof(salt, login)[:16]
	member = membership{
		Server: srv.URL,
		redemption: redemption{
			Upload: strings.Repeat("a", 64),
			Permit: permit{
				Salt:  salt,
				Code:  code,
				From:  nowMS - week,
				Until: nowMS + week,
			},
		},
		SessionSalt: "initial-redeem-salt",
	}
	if err := testDirs.save(authorizationFile, member); err != nil {
		t.Fatalf("save initial authorizationFile failed: %v", err)
	}

	// 1. Cold start -> 409 with rotated salt -> retry succeeds & persists rotated salt.
	if err := member.check(context.Background()); err != nil {
		t.Fatalf("check after restart failed: %v", err)
	}
	var reloaded membership
	if err := testDirs.load(authorizationFile, &reloaded); err != nil {
		t.Fatalf("reload authorizationFile failed: %v", err)
	}
	if reloaded.SessionSalt != "rotated-salt-after-restart-1" {
		t.Fatalf("expected persisted SessionSalt %q, got %q", "rotated-salt-after-restart-1", reloaded.SessionSalt)
	}

	// dirs.guard must still succeed with the in-memory member whose SessionSalt rotated on disk.
	if err := testDirs.guard(member, login, time.Now()); err != nil {
		t.Fatalf("dirs.guard should tolerate SessionSalt rotation on disk, got %v", err)
	}

	// 2. Simulate new CLI process loading authorizationFile from disk and calling /v1/policy.
	clearChallengeCache()
	if _, err := reloaded.policy(context.Background(), clientKind, rep.Version, "sent"); err != nil {
		t.Fatalf("policy in new process failed: %v", err)
	}
	var reloadedAfterPolicy membership
	if err := testDirs.load(authorizationFile, &reloadedAfterPolicy); err != nil {
		t.Fatalf("reload authorizationFile after policy failed: %v", err)
	}
	if reloadedAfterPolicy.SessionSalt != "rotated-salt-from-policy-2" {
		t.Fatalf("expected persisted SessionSalt %q after policy, got %q", "rotated-salt-from-policy-2", reloadedAfterPolicy.SessionSalt)
	}

	// 3. Persistence failure degrades to memory-only without blocking requests.
	prevSealer := storageSealer
	storageSealer = func(data []byte, encrypt bool) ([]byte, error) {
		if encrypt {
			return nil, invalidStorage
		}
		return prevSealer(data, encrypt)
	}
	t.Cleanup(func() { storageSealer = prevSealer })

	clearChallengeCache()
	mu.Lock()
	currentSalt = "memory-only-salt-3"
	mu.Unlock()
	if err := reloadedAfterPolicy.check(context.Background()); err != nil {
		t.Fatalf("expected request to succeed when disk persistence fails, got %v", err)
	}
	if got := peekChallenge(reloadedAfterPolicy.sessionCacheKey()); got.SessionSalt != "memory-only-salt-3" || !got.SaltBound {
		t.Fatalf("expected in-memory salt updated despite write failure, got %+v", got)
	}
}
