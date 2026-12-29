package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ioRetryTries = 50
	ioRetryPause = 10 * time.Millisecond
	ioGoneTries  = 15
	ioGonePause  = time.Millisecond
	staleTempAge = 10 * time.Minute

	desktopLockTimeout = 3 * time.Second
	lockPollInterval   = 5 * time.Millisecond

	// Global lock order: sync.lock -> desktop-evidence.lock -> verified-calls.lock -> quota.lock -> personal-view.lock -> membership.lock -> .storage-key.lock.
	syncLockFile            = "sync.lock"
	desktopEvidenceLockFile = "desktop-evidence.lock"
	verifiedCallsLockFile   = "verified-calls.lock"
	quotaLockFile           = "quota.lock"
	personalViewLockFile    = "personal-view.lock"
	membershipLockFile      = "membership.lock"
	watchLockFile           = "watch.lock"
	storageKeyLockFile      = ".storage-key.lock"
	storageSealFile         = "storage-sealed.dat"
	localPrefsFile          = "preferences.json"
)

type localPrefs struct {
	AutoUpgrade *bool `json:"autoUpgrade,omitempty"`
}

func boolPtr(v bool) *bool {
	return &v
}

func (dirs paths) loadLocalPrefs() (localPrefs, error) {
	if dirs.data == "" {
		return localPrefs{}, os.ErrNotExist
	}
	raw, err := readFile(filepath.Join(dirs.data, localPrefsFile), 4096)
	if err != nil {
		return localPrefs{}, err
	}
	var prefs localPrefs
	if !decodeLocalJSON(raw, &prefs) {
		return localPrefs{}, invalidStorage
	}
	return prefs, nil
}

// localAutoUpgradeEnabled reports whether silent background auto-upgrades are
// allowed by this machine's local user preference (default ON when unset).
func (dirs paths) localAutoUpgradeEnabled() bool {
	prefs, err := dirs.loadLocalPrefs()
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		// Fail-safe: if a local preferences file exists but is unreadable or
		// corrupted, avoid silently replacing the binary until rewritten cleanly.
		return false
	}
	return prefs.AutoUpgrade == nil || *prefs.AutoUpgrade
}

func (dirs paths) setLocalAutoUpgrade(enabled bool) error {
	if err := ensureDataDir(dirs.data); err != nil {
		return invalidStorage
	}
	target := filepath.Join(dirs.data, localPrefsFile)
	if info, err := lstatFile(target); err == nil {
		if !info.Mode().IsRegular() {
			return invalidStorage
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return invalidStorage
	}
	data, err := json.Marshal(localPrefs{AutoUpgrade: boolPtr(enabled)})
	if err != nil {
		return invalidStorage
	}
	return writeAtomicMode(target, data, 0600)
}

var (
	stateLockTimeout = 10 * time.Second
	errLockTimeout   = errors.New("busy")
	errStaleProcess  = errors.New("stale-process")
	errNewerSchema   = errors.New("newer-schema")

	renameFile = os.Rename
	lstatFile  = os.Lstat
	openFile   = os.Open
	removeFile = os.Remove
	sleepRetry = time.Sleep
	ioNow      = time.Now
)

func isReadOnlyStorageGuardErr(err error) bool {
	return errors.Is(err, errStaleProcess) || errors.Is(err, errNewerSchema)
}

func retryIOConflict(fn func() error) error {
	err := fn()
	for i := 0; err != nil && isTransientIOConflict(err) && i < ioRetryTries; i++ {
		sleepRetry(ioRetryPause)
		err = fn()
	}
	return err
}

func removeFileWithRetry(path string) error {
	err := retryIOConflict(func() error { return removeFile(path) })
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func retryIOGone(fn func() error) error {
	err := retryIOConflict(fn)
	for i := 0; err != nil && errors.Is(err, os.ErrNotExist) && !isPathNotFound(err) && i < ioGoneTries; i++ {
		sleepRetry(ioGonePause)
		err = retryIOConflict(fn)
	}
	return err
}

func removeStaleTemps(dir, prefix string, maxAge time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := ioNow()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) > maxAge {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

type heldLockMask uint8

const (
	heldSyncLock heldLockMask = 1 << iota
	heldDesktopEvidenceLock
	heldVerifiedCallsLock
	heldQuotaLock
	heldPersonalViewLock
	heldMembershipLock
)

func businessLockMask(lockFile string) heldLockMask {
	switch lockFile {
	case syncLockFile:
		return heldSyncLock
	case desktopEvidenceLockFile:
		return heldDesktopEvidenceLock
	case verifiedCallsLockFile:
		return heldVerifiedCallsLock
	case quotaLockFile:
		return heldQuotaLock
	case personalViewLockFile:
		return heldPersonalViewLock
	case membershipLockFile:
		return heldMembershipLock
	default:
		return 0
	}
}

type paths struct {
	home, roaming, local, data, defaultData, cache, config string
	heldLocks                                              heldLockMask
}

func (dirs paths) withHeldLock(lockFile string) paths {
	dirs.heldLocks |= businessLockMask(lockFile)
	return dirs
}

func (dirs paths) hasHeldLock(lockFile string) bool {
	mask := businessLockMask(lockFile)
	return mask != 0 && dirs.heldLocks&mask != 0
}

func (dirs paths) trustedDataDir() string {
	if dirs.defaultData != "" {
		return dirs.defaultData
	}
	if dirs.local != "" {
		return filepath.Join(dirs.local, "agy-family-usage")
	}
	return ""
}

// storageSealer and dataDirACL are platform-backed hooks (DPAPI + Windows DACL
// on Windows; AEAD envelope + owner-only mode on Unix) that tests can replace
// to verify encryption, tamper fail-closed behavior, and directory ACL enforcement.
var (
	storageSealer = platformSeal
	dataDirACL    = platformDataDirACL
)

func isCloudSyncPath(path string) bool {
	if isPlatformCloudSyncPath(path) {
		return true
	}
	parts := strings.Split(filepath.Clean(path), string(filepath.Separator))
	for i, part := range parts {
		lower := strings.ToLower(part)
		if lower == "" {
			continue
		}
		if lower == "library" && i+1 < len(parts) {
			next := strings.ToLower(parts[i+1])
			if next == "mobile documents" || next == "cloudstorage" {
				return true
			}
		}
		switch lower {
		case "com~apple~clouddocs",
			"icloud drive",
			"dropbox",
			"google drive",
			"googledrive",
			"my drive",
			"box",
			"box sync",
			"nextcloud",
			"owncloud",
			"pcloud",
			"pclouddrive",
			"mega",
			"syncthing",
			"nutstore",
			"坚果云",
			"baidunetdisk",
			"百度网盘":
			return true
		}
		if lower == "onedrive" || strings.HasPrefix(lower, "onedrive ") || strings.HasPrefix(lower, "onedrive-") {
			return true
		}
	}
	return false
}

const maxProtectedFileBytes = 32 << 20

const storageSealVersion = 1

type storageSealMarker struct {
	Version int   `json:"v"`
	Sealed  bool  `json:"sealed"`
	At      int64 `json:"at,omitempty"`
}

func newStorageSealMarker() storageSealMarker {
	return storageSealMarker{
		Version: storageSealVersion,
		Sealed:  true,
		At:      time.Now().UnixMilli(),
	}
}

var protectedStorageFiles = []string{
	authorizationFile,
	membershipSlotsFile,
	stateFile,
	anchorFile,
	verifiedCallsFile,
	historyFile,
	quotaCacheFile,
	personalFile,
	personalViewFile,
}

func protectedStorageLock(name string) string {
	switch name {
	case authorizationFile, membershipSlotsFile:
		return membershipLockFile
	case stateFile, historyFile:
		return syncLockFile
	case anchorFile:
		return desktopEvidenceLockFile
	case verifiedCallsFile:
		return verifiedCallsLockFile
	case quotaCacheFile:
		return quotaLockFile
	case personalFile, personalViewFile:
		return personalViewLockFile
	default:
		return ""
	}
}

// tryLockSecondaryMigrationFiles acquires non-blocking business locks for all
// existing plaintext secondary protected files whose lock differs from
// primaryName's lock and is not already held by the current call chain. If any
// lock is busy or an error occurs, all acquired locks are released before
// returning.
func (dirs paths) tryLockSecondaryMigrationFiles(primaryName string, isEncrypted func(name string, raw []byte) bool) (func(), error) {
	primaryLock := protectedStorageLock(primaryName)
	locked := make(map[string]bool)
	var unlocks []func()
	releaseAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}

	for _, name := range protectedStorageFiles {
		if name == primaryName {
			continue
		}
		raw, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			releaseAll()
			return nil, err
		}
		if isEncrypted != nil && isEncrypted(name, raw) {
			continue
		}
		lockFile := protectedStorageLock(name)
		if lockFile == "" || lockFile == primaryLock || locked[lockFile] || dirs.hasHeldLock(lockFile) {
			continue
		}
		unlock, err := dirs.tryLockNamed(lockFile)
		if err != nil {
			releaseAll()
			return nil, err
		}
		locked[lockFile] = true
		unlocks = append(unlocks, unlock)
	}
	return releaseAll, nil
}

func decodeLegacyProtectedFile(name string, raw []byte) (any, bool) {
	switch name {
	case authorizationFile:
		var v membership
		if !decodeLocalJSON(raw, &v) || v == (membership{}) {
			return nil, false
		}
		return v, true
	case stateFile:
		var v stateData
		if !decodeLocalJSON(raw, &v) {
			return nil, false
		}
		return v, true
	case personalFile, personalViewFile:
		var v personalCache
		if !decodeLocalJSON(raw, &v) || v.Binding == "" {
			return nil, false
		}
		return v, true
	case anchorFile:
		var v anchorBook
		if !decodeLegacyJSON(raw, &v) || (v.Login == "" && len(v.Accounts) == 0) {
			return nil, false
		}
		return v, true
	case verifiedCallsFile:
		var v verifiedCallBook
		if !decodeLegacyJSON(raw, &v) || (v.Login == "" && len(v.Accounts) == 0) {
			return nil, false
		}
		return v, true
	case historyFile:
		var v bookFile
		if !decodeLegacyJSON(raw, &v) || v.Binding == "" || !validBookFile(&v) {
			return nil, false
		}
		return v, true
	case quotaCacheFile:
		var v quotaCache
		if !decodeLegacyJSON(raw, &v) || v.Binding == "" || v.Raw == "" {
			return nil, false
		}
		return v, true
	default:
		return nil, false
	}
}

// decodeLocalJSON decodes local persisted JSON objects forward-compatibly by
// ignoring unknown future fields while still requiring a single JSON object
// and rejecting trailing data.
func decodeLocalJSON(data []byte, target any) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	return decodeResponse(trimmed, target)
}

func decodeLegacyJSON(data []byte, target any) bool {
	return decodeLocalJSON(data, target)
}

func readFile(path string, limit int64) ([]byte, error) {
	var info os.FileInfo
	err := retryIOConflict(func() error {
		var statErr error
		info, statErr = lstatFile(path)
		return statErr
	})
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, invalidStorage
	}
	var file *os.File
	err = retryIOGone(func() error {
		var openErr error
		file, openErr = openFile(path)
		return openErr
	})
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalidStorage
	}
	return data, nil
}

func readJSON(path string, limit int64, value any) bool {
	data, err := readFile(path, limit)
	return err == nil && json.Unmarshal(data, value) == nil
}

func writeAtomic(path string, data []byte) error {
	return writeAtomicMode(path, data, 0600)
}

func writeAtomicMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".agy-usage-*")
	if err != nil {
		removeStaleTemps(dir, ".agy-usage-", staleTempAge)
		return invalidStorage
	}
	tempPath := temp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tempPath)
		}
		removeStaleTemps(dir, ".agy-usage-", staleTempAge)
	}()
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Chmod(mode)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return invalidStorage
	}
	if err := retryIOConflict(func() error { return renameFile(tempPath, path) }); err != nil {
		return invalidStorage
	}
	renamed = true
	return nil
}

// lock takes a non-blocking exclusive per-user lock so only one sync runs at a time.
func (dirs paths) lock() (func(), error) {
	return dirs.tryLockNamed(syncLockFile)
}

// tryLockNamed acquires a non-blocking exclusive file lock immediately.
// Used by watch.lock singleton detection and syncRun deduplication.
func (dirs paths) tryLockNamed(file string) (func(), error) {
	handle, err := dirs.lockNamed(file)
	if err != nil {
		return nil, err
	}
	return func() { closeLock(handle) }, nil
}

func (dirs paths) lockExclusive(ctx context.Context, file string, timeout time.Duration) (func(), error) {
	return dirs.lockFile(ctx, file, true, timeout)
}

func (dirs paths) lockShared(ctx context.Context, file string, timeout time.Duration) (func(), error) {
	return dirs.lockFile(ctx, file, false, timeout)
}

func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	return writeAtomic(path, data)
}

func parseLogin(raw []byte) string {
	var login struct {
		Email   string `json:"id_token_email"`
		ID      string `json:"id_token"`
		Method  string `json:"auth_method"`
		Project string `json:"quota_project"`
		Token   struct {
			Refresh string `json:"refresh_token"`
		} `json:"token"`
	}
	if bytes.HasPrefix(raw, []byte("go-keyring-base64:")) {
		raw, _ = base64.StdEncoding.DecodeString(string(raw[len("go-keyring-base64:"):]))
	} else if bytes.HasPrefix(raw, []byte("go-keyring-encoded:")) {
		raw, _ = hex.DecodeString(string(raw[len("go-keyring-encoded:"):]))
	}
	if json.Unmarshal(raw, &login) != nil || strings.TrimSpace(login.Token.Refresh) == "" || login.Method != "" && login.Method != "consumer" || login.Project != "" {
		return ""
	}
	email := normalize(login.Email)
	if login.ID != "" {
		parts := strings.Split(login.ID, ".")
		if len(parts) != 3 {
			return ""
		}
		claims, err := base64.RawURLEncoding.DecodeString(parts[1])
		var account struct{ Email string }
		if err != nil || json.Unmarshal(claims, &account) != nil || email != "" && normalize(account.Email) != email {
			return ""
		}
		email = normalize(account.Email)
	}
	if proof("validate", email) == "" {
		return ""
	}
	return email
}

var identitySource = readIdentity

func (dirs paths) login() string {
	return identitySource()
}

// cliLogin returns the active AGY CLI sign-in email, or "" when a CLI-only
// environment sign-in override (agyEnvSignIns) supersedes the system keyring.
// Antigravity Desktop continues to use the system keyring via dirs.login().
func (dirs paths) cliLogin() string {
	if detectEnvSignInOverride(environSource()) != "" {
		return ""
	}
	return dirs.login()
}
