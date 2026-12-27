package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

const (
	hdrClientVersion      = "X-Magpie-Client-Version"
	hdrClientPlatform     = "X-Magpie-Client-Platform"
	hdrClientHash         = "X-Magpie-Client-Hash"
	hdrClientManifestHash = "X-Magpie-Client-Manifest-Hash"
	hdrClientManifestSig  = "X-Magpie-Client-Manifest-Sig"
	hdrIntegrityResult    = "X-Magpie-Integrity"

	// Dynamic challenge-response attestation request headers (v1).
	hdrAttestVersion    = "X-Magpie-Attest-Version"
	hdrAttestTimestamp  = "X-Magpie-Attest-Timestamp"
	hdrAttestNonce      = "X-Magpie-Attest-Nonce"
	hdrAttestBodySHA256 = "X-Magpie-Attest-Body-SHA256"
	hdrAttestSig        = "X-Magpie-Attest-Sig"

	// Dynamic challenge-response server response headers (v1).
	hdrChallenge        = "X-Magpie-Challenge"
	hdrChallengeExpires = "X-Magpie-Challenge-Expires"
	hdrChallengeSalt    = "X-Magpie-Challenge-Salt"

	attestProtocolVersion      = "v1"
	integrityChallengeExpired  = "challenge-expired"
	integrityChallengeRequired = "challenge-required"
	defaultChallengeTTL        = 5 * time.Minute
	maxChallengeTTL            = 5 * time.Minute
	maxCachedChallengeSessions = 64
)

type integrityReport struct {
	Version        string
	Platform       string
	BinaryHash     string
	ManifestHash   string
	ManifestSig    string
	ManifestOK     bool
	ManifestIssues []string
}

var integrityOverride func() integrityReport
var executablePath = os.Executable

func canonicalPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	dir := filepath.Dir(cleaned)
	if dir != cleaned {
		if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Clean(filepath.Join(resolvedDir, filepath.Base(cleaned)))
		}
	}
	return cleaned
}

func defaultPluginRoot(home string) string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return canonicalPath(filepath.Join(home, ".gemini", "config", "plugins", "agy-usage"))
}

func currentIntegrity(dirs paths) integrityReport {
	if integrityOverride != nil {
		return integrityOverride()
	}
	exePath, err := executablePath()
	if err != nil {
		return integrityReport{Version: version, Platform: familyupdate.PlatformID(), ManifestOK: false, ManifestIssues: []string{"executable"}}
	}
	exePath = canonicalPath(exePath)
	home := dirs.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return assessIntegrityAt(exePath, pluginRootDirWithHome(exePath, home), dirs.trustedDataDir(), version, releasePublicKey)
}

func pluginRootDir(exePath string) string {
	home, _ := os.UserHomeDir()
	return pluginRootDirWithHome(exePath, home)
}

func pluginRootDirWithHome(exePath, home string) string {
	canonicalExe := canonicalPath(exePath)
	dir := canonicalPath(filepath.Dir(canonicalExe))
	if strings.EqualFold(filepath.Base(dir), "plugin-updates") && strings.TrimSpace(home) != "" {
		return defaultPluginRoot(home)
	}
	return dir
}

func assessIntegrityAt(exePath, pluginRoot, dataDir, ver, pubKey string) integrityReport {
	return assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, familyupdate.PlatformID())
}

func assessIntegrityAtFor(exePath, pluginRoot, dataDir, ver, pubKey, platform string) integrityReport {
	exeName := familyupdate.BinaryNameForPlatform(platform)
	rep := integrityReport{Version: ver, Platform: platform}
	canonicalExe := canonicalPath(exePath)
	exeDir := canonicalPath(filepath.Dir(canonicalExe))
	selfHash, selfSize, err := familyupdate.FileDigest(canonicalExe)
	if err != nil {
		rep.ManifestOK = false
		rep.ManifestIssues = []string{exeName}
		return rep
	}
	rep.BinaryHash = selfHash
	if strings.TrimSpace(pubKey) == "" {
		// Unkeyed local development build: report real binary hash with manifestOk=false
		// so server strictly rejects unofficial builds.
		rep.ManifestOK = false
		rep.ManifestIssues = []string{"unsigned-build"}
		return rep
	}

	// Case 1: Auto-updated staged binary running from <trustedDataDir>/plugin-updates/.
	// Always verify the real plugin directory manifest so tampered hooks.json/mcp_config.json/plugin.json
	// cannot be bypassed by launching the staged binary directly.
	if dataDir != "" {
		updatesDir := canonicalPath(filepath.Join(dataDir, "plugin-updates"))
		if pathEqual(exeDir, updatesDir) {
			if rel, ok := readMatchingStagedRelease(updatesDir, canonicalExe, platform, ver, selfHash, selfSize, pubKey); ok {
				root := canonicalPath(pluginRoot)
				if root == "" || pathEqual(root, updatesDir) {
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						root = defaultPluginRoot(home)
					}
				}
				if root == "" || pathEqual(root, updatesDir) {
					rep.ManifestOK = false
					rep.ManifestIssues = []string{"manifest.json"}
					return rep
				}
				if _, rootIssues := familyupdate.VerifyManifestFor(root, clientKind, platform, pubKey); len(rootIssues) > 0 {
					rep.ManifestOK = false
					rep.ManifestIssues = rootIssues
					return rep
				}
				rep.ManifestHash = fmt.Sprintf("release:%d", rel.Size)
				rep.ManifestSig = rel.Signature
				rep.ManifestOK = true
				return rep
			}
		}
	}

	// Case 2: Standard install where the running exe IS pluginRoot/<exeName>.
	root := canonicalPath(pluginRoot)
	manifest, issues := familyupdate.VerifyManifestFor(root, clientKind, platform, pubKey)
	if len(issues) > 0 {
		rep.ManifestOK = false
		rep.ManifestIssues = issues
		return rep
	}
	if pathEqual(exeDir, root) {
		if exeEntry, ok := manifest.Files[exeName]; ok &&
			strings.EqualFold(exeEntry.SHA256, selfHash) && exeEntry.Size == selfSize && manifest.Version == ver {
			rep.ManifestHash = manifest.ManifestHash
			rep.ManifestSig = manifest.Signature
			rep.ManifestOK = true
			return rep
		}
	}

	rep.ManifestOK = false
	rep.ManifestIssues = []string{exeName}
	return rep
}

func readMatchingStagedRelease(updatesDir, exePath, platform, ver, selfHash string, selfSize int64, pubKey string) (familyupdate.Release, bool) {
	base := filepath.Base(exePath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	candidates := []string{
		stem + ".json",
	}
	if len(selfHash) >= 16 {
		perVer := clientKind + "-" + ver + "-" + strings.ToLower(selfHash[:16]) + ".json"
		if perVer != candidates[0] {
			candidates = append(candidates, perVer)
		}
	}
	candidates = append(candidates, clientKind+".json")
	for _, name := range candidates {
		raw, err := os.ReadFile(filepath.Join(updatesDir, name))
		if err != nil || len(raw) > 4096 {
			continue
		}
		var rel familyupdate.Release
		if json.Unmarshal(raw, &rel) == nil &&
			rel.Client == clientKind &&
			rel.Version == ver &&
			rel.Size == selfSize &&
			strings.EqualFold(rel.SHA256, selfHash) &&
			rel.TrustedFor(platform, clientKind, "0.0.0", pubKey) {
			return rel, true
		}
	}
	return familyupdate.Release{}, false
}

func (rep integrityReport) headers() map[string]string {
	out := map[string]string{}
	if rep.Version != "" {
		out[hdrClientVersion] = rep.Version
	}
	if rep.Platform != "" {
		out[hdrClientPlatform] = rep.Platform
	}
	if rep.BinaryHash != "" {
		out[hdrClientHash] = rep.BinaryHash
	}
	if rep.ManifestHash != "" {
		out[hdrClientManifestHash] = rep.ManifestHash
	}
	if rep.ManifestSig != "" {
		out[hdrClientManifestSig] = rep.ManifestSig
	}
	return out
}

// attestNow is overridable in tests for deterministic timestamp and expiry checks.
var attestNow = time.Now

type cachedChallenge struct {
	Nonce       string
	ExpiresAt   time.Time
	SessionSalt string
	SaltBound   bool
}

var (
	challengeMu    sync.Mutex
	challengeCache = map[string]cachedChallenge{}
)

func clearChallengeCache() {
	challengeMu.Lock()
	challengeCache = map[string]cachedChallenge{}
	challengeMu.Unlock()
}

// normalizeChallengeExpiry converts a Unix timestamp in seconds or milliseconds
// into a UTC time.Time. Non-positive values return the zero time.
func normalizeChallengeExpiry(raw int64) time.Time {
	if raw <= 0 {
		return time.Time{}
	}
	if raw >= 1_000_000_000_000 {
		return time.UnixMilli(raw).UTC()
	}
	return time.Unix(raw, 0).UTC()
}

// parseChallengeHeaders extracts optional challenge nonce, expiration timestamp,
// and per-session key-derivation salt from server HTTP response headers.
func parseChallengeHeaders(h http.Header) (nonce string, expiresAt time.Time, sessionSalt string) {
	if h == nil {
		return "", time.Time{}, ""
	}
	nonce = strings.TrimSpace(h.Get(hdrChallenge))
	sessionSalt = strings.TrimSpace(h.Get(hdrChallengeSalt))
	if rawExp := strings.TrimSpace(h.Get(hdrChallengeExpires)); rawExp != "" {
		if parsed, err := strconv.ParseInt(rawExp, 10, 64); err == nil {
			expiresAt = normalizeChallengeExpiry(parsed)
		}
	}
	return nonce, expiresAt, sessionSalt
}

// storeChallenge caches a one-time server challenge and/or session salt in
// memory for the given member session key, preserving any previously
// negotiated in-session salt when sessionSalt is empty.
func storeChallenge(sessionKey, nonce string, expiresAt time.Time, sessionSalt string, now time.Time) {
	storeChallengeWithOptions(sessionKey, nonce, expiresAt, sessionSalt, now, false)
}

// storeChallengeWithOptions caches a one-time server challenge and/or session
// salt in memory. When resetSalt is true and sessionSalt is empty (e.g. a 409
// challenge retry or /v1/policy response that explicitly issued a challenge
// without a salt), any stale in-memory salt is cleared so the new challenge
// does not inherit an outdated salt.
func storeChallengeWithOptions(sessionKey, nonce string, expiresAt time.Time, sessionSalt string, now time.Time, resetSalt bool) {
	sessionKey = strings.TrimSpace(sessionKey)
	nonce = strings.TrimSpace(nonce)
	sessionSalt = strings.TrimSpace(sessionSalt)
	if sessionKey == "" || (nonce == "" && sessionSalt == "") {
		return
	}
	challengeMu.Lock()
	defer challengeMu.Unlock()
	if len(challengeCache) >= maxCachedChallengeSessions {
		for k, entry := range challengeCache {
			if entry.Nonce == "" && entry.SessionSalt == "" {
				delete(challengeCache, k)
				continue
			}
			if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) && entry.SessionSalt == "" {
				delete(challengeCache, k)
			}
		}
		if len(challengeCache) >= maxCachedChallengeSessions {
			for k := range challengeCache {
				delete(challengeCache, k)
				break
			}
		}
	}
	entry := challengeCache[sessionKey]
	if sessionSalt != "" {
		entry.SessionSalt = sessionSalt
		entry.SaltBound = true
	} else if resetSalt && nonce != "" {
		entry.SessionSalt = ""
		entry.SaltBound = false
	}
	if nonce != "" {
		if expiresAt.IsZero() {
			expiresAt = now.Add(defaultChallengeTTL)
		} else if maxExp := now.Add(maxChallengeTTL); expiresAt.After(maxExp) {
			expiresAt = maxExp
		}
		if now.Before(expiresAt) {
			entry.Nonce = nonce
			entry.ExpiresAt = expiresAt
			entry.SaltBound = entry.SessionSalt != ""
		}
	}
	challengeCache[sessionKey] = entry
}

// takeChallenge atomically consumes and returns the cached one-time server
// challenge for sessionKey if it has not expired, while preserving any
// negotiated session salt.
func takeChallenge(sessionKey string, now time.Time) (nonce, sessionSalt string) {
	nonce, sessionSalt, _ = takeChallengeState(sessionKey, now)
	return nonce, sessionSalt
}

// takeChallengeState atomically consumes the cached one-time server challenge
// and reports whether the consumed challenge had an explicitly bound session
// salt in memory.
func takeChallengeState(sessionKey string, now time.Time) (nonce, sessionSalt string, saltBound bool) {
	sessionKey = strings.TrimSpace(sessionKey)
	if sessionKey == "" {
		return "", "", false
	}
	challengeMu.Lock()
	defer challengeMu.Unlock()
	entry, ok := challengeCache[sessionKey]
	if !ok {
		return "", "", false
	}
	sessionSalt = entry.SessionSalt
	saltBound = entry.SaltBound && sessionSalt != ""
	if entry.Nonce != "" {
		if entry.ExpiresAt.IsZero() || now.Before(entry.ExpiresAt) {
			nonce = entry.Nonce
		}
		entry.Nonce = ""
		entry.ExpiresAt = time.Time{}
		if entry.SessionSalt == "" {
			delete(challengeCache, sessionKey)
		} else {
			challengeCache[sessionKey] = entry
		}
	}
	return nonce, sessionSalt, saltBound
}

// peekChallenge returns the currently cached challenge without consuming it.
func peekChallenge(sessionKey string) cachedChallenge {
	challengeMu.Lock()
	defer challengeMu.Unlock()
	return challengeCache[strings.TrimSpace(sessionKey)]
}

// bodySHA256Hex computes the lowercase hex SHA-256 digest of raw HTTP body bytes.
func bodySHA256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// deriveDeviceAttestKey derives a 32-byte per-device signing key bound to the
// device upload token, membership permit, client binary/manifest identity, and
// optional server-negotiated session salt.
func deriveDeviceAttestKey(uploadToken string, grant permit, rep integrityReport, sessionSalt string) []byte {
	keyMaterial := []byte(strings.TrimSpace(uploadToken))
	if raw, err := hex.DecodeString(strings.TrimSpace(uploadToken)); err == nil && len(raw) > 0 {
		keyMaterial = raw
	}
	mac := hmac.New(sha256.New, keyMaterial)
	mac.Write([]byte("agy-family-usage/device-session-key/v1\n"))
	mac.Write([]byte(strings.TrimSpace(grant.Salt) + "\n"))
	mac.Write([]byte(strings.TrimSpace(grant.Code) + "\n"))
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(rep.BinaryHash)) + "\n"))
	mac.Write([]byte(strings.TrimSpace(rep.ManifestHash) + "\n"))
	mac.Write([]byte(strings.TrimSpace(sessionSalt) + "\n"))
	return mac.Sum(nil)
}

// attestCanonicalString builds the newline-delimited canonical string bound to
// protocol version, HTTP method, request path, Unix timestamp (seconds), server
// nonce, binary SHA-256, manifest hash, and request body SHA-256.
func attestCanonicalString(method, path string, timestampSec int64, nonce string, rep integrityReport, bodyHash string) string {
	return fmt.Sprintf("agy-family-usage/attest/v1\n%s\n%s\n%s\n%d\n%s\n%s\n%s\n%s\n",
		attestProtocolVersion,
		strings.ToUpper(strings.TrimSpace(method)),
		path,
		timestampSec,
		strings.TrimSpace(nonce),
		strings.ToLower(strings.TrimSpace(rep.BinaryHash)),
		strings.TrimSpace(rep.ManifestHash),
		strings.ToLower(strings.TrimSpace(bodyHash)),
	)
}

// signAttestRequest computes the lowercase hex HMAC-SHA256 attestation signature.
func signAttestRequest(method, path string, timestampSec int64, nonce string, body []byte, uploadToken string, grant permit, rep integrityReport, sessionSalt string) (bodyHash, sigHex string) {
	bodyHash = bodySHA256Hex(body)
	canonical := attestCanonicalString(method, path, timestampSec, nonce, rep, bodyHash)
	key := deriveDeviceAttestKey(uploadToken, grant, rep, sessionSalt)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(canonical))
	return bodyHash, hex.EncodeToString(mac.Sum(nil))
}

// attestHeaders returns the existing static integrity metadata headers together
// with dynamic challenge-response attestation headers for the given request.
func (rep integrityReport) attestHeaders(method, path string, body []byte, uploadToken string, grant permit, nonce, sessionSalt string, now time.Time) map[string]string {
	out := rep.headers()
	ts := now.Unix()
	bodyHash, sigHex := signAttestRequest(method, path, ts, nonce, body, uploadToken, grant, rep, sessionSalt)
	out[hdrAttestVersion] = attestProtocolVersion
	out[hdrAttestTimestamp] = strconv.FormatInt(ts, 10)
	if trimmedNonce := strings.TrimSpace(nonce); trimmedNonce != "" {
		out[hdrAttestNonce] = trimmedNonce
	}
	out[hdrAttestBodySHA256] = bodyHash
	out[hdrAttestSig] = sigHex
	return out
}
