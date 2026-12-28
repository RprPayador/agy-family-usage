//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type lockHandle = *os.File

func isTransientIOConflict(error) bool { return false }

func isPathNotFound(error) bool { return false }

// currentUIDFunc returns the effective user ID; overridable in unit tests.
var currentUIDFunc = os.Getuid

var globalSharedDirs = []string{
	"/tmp",
	"/var/tmp",
	"/private/tmp",
	"/private/var/tmp",
	"/dev/shm",
	"/Users/Shared",
}

func localPath(path string) bool {
	return filepath.IsAbs(path)
}

func pathEqual(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isUnderPath(path, base string) bool {
	cp := filepath.Clean(path)
	cb := filepath.Clean(base)
	if strings.EqualFold(cp, cb) {
		return true
	}
	prefix := strings.ToLower(cb) + "/"
	return strings.HasPrefix(strings.ToLower(cp), prefix)
}

func isGlobalSharedPath(path string) bool {
	for _, base := range globalSharedDirs {
		if isUnderPath(path, base) {
			return true
		}
	}
	return false
}

func isDirectGlobalSharedDir(path string) bool {
	cp := filepath.Clean(path)
	for _, base := range globalSharedDirs {
		if strings.EqualFold(cp, base) {
			return true
		}
	}
	return false
}

func isCloudSyncPath(path string) bool {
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

func statUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Uid, true
}

func rejectSymlinkFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return invalidStorage
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: state file cannot be a symlink or non-regular file", invalidStorage)
	}
	return nil
}

func validateCustomDataDir(raw string) (string, error) {
	if !localPath(raw) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be an absolute path", invalidStorage)
	}
	cleaned := filepath.Clean(raw)
	if cleaned == string(filepath.Separator) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be root directory", invalidStorage)
	}
	canon := canonicalDataDir(cleaned)
	if isGlobalSharedPath(cleaned) || (canon != "" && isGlobalSharedPath(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot point to a shared directory", invalidStorage)
	}
	if isCloudSyncPath(cleaned) || (canon != "" && isCloudSyncPath(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot point to a cloud-synced directory", invalidStorage)
	}
	uid := uint32(currentUIDFunc())
	info, err := os.Lstat(cleaned)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be a symlink", invalidStorage)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be a directory", invalidStorage)
		}
		owner, ok := statUID(info)
		if !ok || owner != uid {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be owned by current user", invalidStorage)
		}
		if info.Mode().Perm()&0077 != 0 {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA permissions are too broad (require 0700)", invalidStorage)
		}
		return cleaned, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: failed to inspect data directory path", invalidStorage)
	}
	// Target does not exist yet: inspect nearest existing ancestor (following
	// legitimate system/distro ancestor symlinks such as /home -> /var/home).
	cur := filepath.Dir(cleaned)
	for {
		pInfo, pErr := os.Stat(cur)
		if pErr == nil {
			if !pInfo.IsDir() {
				return "", fmt.Errorf("%w: non-directory component in data directory path", invalidStorage)
			}
			owner, ok := statUID(pInfo)
			if !ok || (owner != uid && owner != 0) {
				return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA parent directory is owned by another user", invalidStorage)
			}
			break
		}
		if !errors.Is(pErr, os.ErrNotExist) {
			return "", fmt.Errorf("%w: failed to inspect data directory path", invalidStorage)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return cleaned, nil
}

func ensureDataDir(dir string) error {
	if !localPath(dir) {
		return invalidStorage
	}
	cleaned := filepath.Clean(dir)
	canon := canonicalDataDir(cleaned)
	if cleaned == string(filepath.Separator) ||
		isDirectGlobalSharedDir(cleaned) || (canon != "" && isDirectGlobalSharedDir(canon)) ||
		isCloudSyncPath(cleaned) || (canon != "" && isCloudSyncPath(canon)) {
		return invalidStorage
	}
	info, err := os.Lstat(cleaned)
	if errors.Is(err, os.ErrNotExist) {
		if os.MkdirAll(cleaned, 0700) != nil {
			return invalidStorage
		}
		info, err = os.Lstat(cleaned)
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return invalidStorage
	}
	owner, ok := statUID(info)
	if !ok || owner != uint32(currentUIDFunc()) {
		return invalidStorage
	}
	if dataDirACL != nil {
		if dataDirACL(cleaned) != nil {
			return invalidStorage
		}
	} else if info.Mode().Perm() != 0700 {
		if os.Chmod(cleaned, 0700) != nil {
			return invalidStorage
		}
	}
	return nil
}

func validateExistingDataDir(dir string) error {
	if !localPath(dir) {
		return invalidStorage
	}
	cleaned := filepath.Clean(dir)
	if cleaned == string(filepath.Separator) || isDirectGlobalSharedDir(cleaned) || isCloudSyncPath(cleaned) {
		return invalidStorage
	}
	info, err := os.Lstat(cleaned)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return invalidStorage
	}
	owner, ok := statUID(info)
	if !ok || owner != uint32(currentUIDFunc()) {
		return invalidStorage
	}
	return nil
}

func layout() (paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || !localPath(home) {
		return paths{}, invalidStorage
	}
	var roaming, local string
	if runtime.GOOS == "darwin" {
		appSupport := filepath.Join(home, "Library", "Application Support")
		roaming = appSupport
		local = appSupport
	} else {
		roaming = filepath.Join(home, ".config")
		if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
			roaming = custom
		}
		local = filepath.Join(home, ".local", "share")
		if custom := os.Getenv("XDG_DATA_HOME"); localPath(custom) {
			local = custom
		}
	}
	defaultData := filepath.Join(local, "agy-family-usage")
	data := defaultData
	if custom := strings.TrimSpace(os.Getenv("AGY_FAMILY_USAGE_DATA")); custom != "" {
		validated, err := validateCustomDataDir(custom)
		if err != nil {
			return paths{}, err
		}
		data = validated
	}
	cache := filepath.Join(home, ".cache", "magpie")
	config := filepath.Join(home, ".config", "magpie")
	if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
		config = filepath.Join(custom, "magpie")
	}
	return paths{home: home, roaming: roaming, local: local, data: data, defaultData: defaultData, cache: cache, config: config}, nil
}

// platformSeal is the default fallback for the cross-platform storageSealer
// hook; on Unix, dirs.save/load/loadMigrating use per-dataDir AEAD envelopes
// bound to the filename via AAD instead of a stateless byte sealer.
func platformSeal(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, invalidStorage
	}
	return data, nil
}

func platformDataDirACL(dir string) error {
	return os.Chmod(dir, 0700)
}

// save encrypts state and ledger files using a versioned AES-256-GCM envelope
// backed by the platform keystore (macOS Keychain or Linux Secret Service /
// machine-bound fallback) and writes them atomically with 0600 permissions
// inside a validated 0700 directory.
func (dirs paths) save(name string, value any) error {
	if err := ensureDataDir(dirs.data); err != nil {
		return err
	}
	target := filepath.Join(dirs.data, name)
	if err := rejectSymlinkFile(target); err != nil {
		return err
	}
	key, err := getOrCreateMasterKey(dirs.data)
	if err != nil {
		return err
	}
	defer zeroBytes(key)
	return dirs.saveWithKey(name, value, key)
}

func (dirs paths) saveWithKey(name string, value any, key []byte) error {
	target := filepath.Join(dirs.data, name)
	if err := rejectSymlinkFile(target); err != nil {
		return err
	}
	plain, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	defer zeroBytes(plain)

	sealed, err := sealEnvelope(key, name, plain)
	if err != nil {
		return err
	}
	return writeAtomicMode(target, sealed, 0600)
}

func fileHasEnvelopeMagic(path string) bool {
	info, err := lstatFile(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < int64(len(envelopeMagic)) {
		return false
	}
	f, err := openFile(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, len(envelopeMagic))
	n, err := io.ReadFull(f, buf)
	if err != nil || n != len(envelopeMagic) {
		return false
	}
	return hasEnvelopeMagic(buf)
}

func (dirs paths) writeStorageSeal() error {
	return dirs.save(storageSealFile, newStorageSealMarker())
}

func (dirs paths) hasValidStorageSeal() bool {
	return dirs.hasValidStorageSealWithLock(false)
}

// hasValidStorageSealLocked is the lock-held variant of hasValidStorageSeal for
// callers that already hold acquireStorageKeyLock(dirs.data).
func (dirs paths) hasValidStorageSealLocked() bool {
	return dirs.hasValidStorageSealWithLock(true)
}

func (dirs paths) openEnvelopeWithRefresh(name string, raw []byte, locked bool) ([]byte, error) {
	if !hasEnvelopeMagic(raw) {
		return nil, invalidStorage
	}
	key, fromCache, err := getMasterKeyWithLock(dirs.data, locked)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	plain, err := openEnvelope(key, name, raw)
	if err == nil || !fromCache {
		return plain, err
	}

	refreshedKey, reloadErr := reloadMasterKeyWithLock(dirs.data, locked)
	if reloadErr != nil {
		return nil, invalidStorage
	}
	defer zeroBytes(refreshedKey)

	if bytes.Equal(refreshedKey, key) {
		return nil, invalidStorage
	}
	plain, err = openEnvelope(refreshedKey, name, raw)
	if err != nil {
		return nil, invalidStorage
	}
	return plain, nil
}

func (dirs paths) hasValidStorageSealWithLock(locked bool) bool {
	raw, err := readFile(filepath.Join(dirs.data, storageSealFile), maxProtectedFileBytes)
	if err != nil || !hasEnvelopeMagic(raw) {
		return false
	}
	plain, err := dirs.openEnvelopeWithRefresh(storageSealFile, raw, locked)
	if err != nil {
		return false
	}
	defer zeroBytes(plain)
	var marker storageSealMarker
	return strict(plain, &marker) && marker.Version == storageSealVersion && marker.Sealed
}

// isStorageEncrypted reports whether dataDir has already entered encrypted mode.
// Once true, plaintext fallback and legacy migration are permanently disabled.
func (dirs paths) isStorageEncrypted() bool {
	return dirs.isStorageEncryptedWithLock(false)
}

// isStorageEncryptedLocked is the lock-held variant of isStorageEncrypted for
// callers that already hold acquireStorageKeyLock(dirs.data).
func (dirs paths) isStorageEncryptedLocked() bool {
	return dirs.isStorageEncryptedWithLock(true)
}

func (dirs paths) isStorageEncryptedWithLock(locked bool) bool {
	if locked {
		if dirs.hasValidStorageSealLocked() || fileHasEnvelopeMagic(filepath.Join(dirs.data, storageSealFile)) {
			return true
		}
		if masterKeyPresentLocked(dirs.data) {
			return true
		}
	} else {
		if dirs.hasValidStorageSeal() || fileHasEnvelopeMagic(filepath.Join(dirs.data, storageSealFile)) {
			return true
		}
		if masterKeyPresent(dirs.data) {
			return true
		}
	}
	for _, name := range protectedStorageFiles {
		if fileHasEnvelopeMagic(filepath.Join(dirs.data, name)) {
			return true
		}
	}
	return false
}

// migrateLegacyStorage upgrades a validated legacy v0.4.17 plaintext directory
// in one shot under a cross-process exclusive leaf lock, encrypting primaryName
// and any remaining valid legacy plaintext files before writing the one-way
// storage seal marker.
func (dirs paths) migrateLegacyStorage(primaryName string, primaryValue any) error {
	deadline := time.Now().Add(stateLockTimeout)
	for {
		unlock, err := acquireStorageKeyLock(dirs.data)
		if err != nil {
			return err
		}

		current, readErr := readFile(filepath.Join(dirs.data, primaryName), maxProtectedFileBytes)
		if errors.Is(readErr, os.ErrNotExist) {
			unlock()
			return nil
		}
		if readErr != nil {
			unlock()
			return invalidStorage
		}
		if hasEnvelopeMagic(current) {
			// Another process already migrated this file while we waited for the lock.
			unlock()
			return nil
		}
		if dirs.isStorageEncryptedLocked() {
			unlock()
			return invalidStorage
		}

		unlockSecondary, secErr := dirs.tryLockSecondaryMigrationFiles(primaryName, func(_ string, raw []byte) bool {
			return hasEnvelopeMagic(raw)
		})
		if errors.Is(secErr, errLockTimeout) {
			unlock()
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return errLockTimeout
			}
			time.Sleep(min(lockPollInterval, remaining))
			continue
		}
		if secErr != nil {
			unlock()
			return secErr
		}
		defer func() {
			unlockSecondary()
			unlock()
		}()
		break
	}

	key, err := getOrCreateMasterKeyLocked(dirs.data)
	if err != nil {
		return err
	}
	defer zeroBytes(key)
	if err := dirs.saveWithKey(primaryName, primaryValue, key); err != nil {
		return err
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
			return err
		}
		if hasEnvelopeMagic(raw) {
			continue
		}
		if decoded, ok := decodeLegacyProtectedFile(name, raw); ok {
			if err := dirs.saveWithKey(name, decoded, key); err != nil {
				return err
			}
		}
	}
	return dirs.saveWithKey(storageSealFile, newStorageSealMarker(), key)
}

// waitForPendingMigration blocks until any in-flight one-shot legacy migration
// completes, then re-reads name so concurrent readers do not fail mid-migration.
func (dirs paths) waitForPendingMigration(name string) ([]byte, error) {
	unlock, err := acquireStorageKeyLock(dirs.data)
	if err != nil {
		return nil, invalidStorage
	}
	unlock()
	return readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
}

// load decrypts AEAD-protected state files and, only when the directory has not
// yet entered encrypted mode, transparently upgrades legacy v0.4.17 plaintext
// JSON files in place upon successful strict validation.
func (dirs paths) load(name string, value any) error {
	if err := validateExistingDataDir(dirs.data); err != nil {
		return err
	}
	raw, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return invalidStorage
	}
	if !hasEnvelopeMagic(raw) && dirs.isStorageEncrypted() {
		if refreshed, refreshErr := dirs.waitForPendingMigration(name); refreshErr == nil && hasEnvelopeMagic(refreshed) {
			raw = refreshed
		}
		if !hasEnvelopeMagic(raw) {
			return invalidStorage
		}
	}
	if hasEnvelopeMagic(raw) {
		plain, err := dirs.openEnvelopeWithRefresh(name, raw, false)
		if err != nil {
			return err
		}
		defer zeroBytes(plain)

		if !dirs.decodeProtected(name, plain, value) {
			return invalidStorage
		}
		return nil
	}
	// Legacy v0.4.17 plaintext JSON: strictly validate, then atomically migrate
	// the legacy directory to AEAD envelopes and seal it under an exclusive lock.
	if !dirs.decodeProtected(name, raw, value) {
		return invalidStorage
	}
	return dirs.migrateLegacyStorage(name, value)
}

// loadMigrating loads a protected JSON ledger file using Unix AEAD envelopes.
// Only when the directory has not yet entered encrypted mode (for example, an
// existing user upgrading from an earlier release that wrote plaintext JSON
// ledgers), it falls back to decoding a well-formed legacy JSON object and
// returns migrated=true so the caller can validate domain invariants and
// atomically re-encrypt and seal the directory. Once encrypted, plaintext files,
// tampered envelopes, and corrupted files all fail closed.
func (dirs paths) loadMigrating(name string, value any) (migrated bool, err error) {
	if err := validateExistingDataDir(dirs.data); err != nil {
		return false, err
	}
	raw, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, os.ErrNotExist
	}
	if err != nil {
		return false, invalidStorage
	}
	if !hasEnvelopeMagic(raw) && dirs.isStorageEncrypted() {
		if refreshed, refreshErr := dirs.waitForPendingMigration(name); refreshErr == nil && hasEnvelopeMagic(refreshed) {
			raw = refreshed
		}
		if !hasEnvelopeMagic(raw) {
			return false, invalidStorage
		}
	}
	if hasEnvelopeMagic(raw) {
		plain, err := dirs.openEnvelopeWithRefresh(name, raw, false)
		if err != nil {
			return false, err
		}
		defer zeroBytes(plain)

		if !dirs.decodeProtected(name, plain, value) {
			return false, invalidStorage
		}
		return false, nil
	}
	if !decodeLegacyJSON(raw, value) {
		return false, invalidStorage
	}
	return true, nil
}

func (dirs paths) unseal(name string, raw []byte) ([]byte, error) {
	if !hasEnvelopeMagic(raw) {
		return nil, invalidStorage
	}
	return dirs.openEnvelopeWithRefresh(name, raw, false)
}

func (dirs paths) clearStorageKey() {
	deleteMasterKey(dirs.data)
}
func closeLock(handle lockHandle) {
	if handle == nil {
		return
	}
	_ = syscall.Flock(int(handle.Fd()), syscall.LOCK_UN)
	_ = handle.Close()
}

func (dirs paths) openLockHandle(file string) (*os.File, error) {
	if err := ensureDataDir(dirs.data); err != nil {
		return nil, err
	}
	path := filepath.Join(dirs.data, file)
	if err := rejectSymlinkFile(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
}

func tryFlock(handle *os.File, exclusive bool) (bool, error) {
	how := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		how = syscall.LOCK_EX | syscall.LOCK_NB
	}
	err := syscall.Flock(int(handle.Fd()), how)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

func (dirs paths) lockNamed(file string) (lockHandle, error) {
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return nil, err
	}
	acquired, err := tryFlock(handle, true)
	if err != nil {
		_ = handle.Close()
		return nil, err
	}
	if !acquired {
		_ = handle.Close()
		return nil, errLockTimeout
	}
	return handle, nil
}

// lockFile acquires a blocking exclusive or shared lock using flock
// with bounded polling timeout and context cancellation.
func (dirs paths) lockFile(ctx context.Context, file string, exclusive bool, timeout time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		acquired, err := tryFlock(handle, exclusive)
		if err != nil {
			_ = handle.Close()
			return nil, err
		}
		if acquired {
			return func() { closeLock(handle) }, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			_ = handle.Close()
			return nil, errLockTimeout
		}
		wait := min(lockPollInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = handle.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
