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

	// Global lock order: sync.lock -> desktop-evidence.lock -> verified-calls.lock -> quota.lock -> personal-view.lock.
	syncLockFile            = "sync.lock"
	desktopEvidenceLockFile = "desktop-evidence.lock"
	verifiedCallsLockFile   = "verified-calls.lock"
	quotaLockFile           = "quota.lock"
	personalViewLockFile    = "personal-view.lock"
	watchLockFile           = "watch.lock"
)

var (
	stateLockTimeout = 10 * time.Second
	errLockTimeout   = errors.New("busy")

	renameFile = os.Rename
	lstatFile  = os.Lstat
	openFile   = os.Open
	sleepRetry = time.Sleep
	ioNow      = time.Now
)

func retryIOConflict(fn func() error) error {
	err := fn()
	for i := 0; err != nil && isTransientIOConflict(err) && i < ioRetryTries; i++ {
		sleepRetry(ioRetryPause)
		err = fn()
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

type paths struct {
	home, roaming, local, data, defaultData, cache, config string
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
// on Windows; owner-only mode on Unix) that tests can replace to verify
// encryption, tamper fail-closed behavior, and directory ACL enforcement.
var (
	storageSealer = platformSeal
	dataDirACL    = platformDataDirACL
)

const maxProtectedFileBytes = 32 << 20

func ensureDataDir(dir string) error {
	if os.MkdirAll(dir, 0700) != nil {
		return invalidStorage
	}
	if dataDirACL != nil {
		if dataDirACL(dir) != nil {
			return invalidStorage
		}
	}
	return nil
}

func (dirs paths) save(name string, value any) error {
	if ensureDataDir(dirs.data) != nil {
		return invalidStorage
	}
	data, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	sealed, err := storageSealer(data, true)
	if err != nil {
		return invalidStorage
	}
	return writeAtomic(filepath.Join(dirs.data, name), sealed)
}

func (dirs paths) load(name string, value any) error {
	sealed, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return invalidStorage
	}
	plain, err := storageSealer(sealed, false)
	if err != nil || !strict(plain, value) {
		return invalidStorage
	}
	return nil
}

func decodeLegacyJSON(data []byte, target any) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	return decodeResponse(trimmed, target)
}

// loadMigrating loads a protected JSON ledger file via storageSealer. When
// unsealing fails (for example, an existing Windows user upgrading from an
// earlier release that wrote plaintext JSON), it falls back to decoding a
// well-formed legacy JSON object and returns migrated=true so the caller can
// validate domain invariants and atomically re-encrypt the file via dirs.save().
// Files that are neither valid sealed ciphertext nor valid legacy JSON fail closed.
func (dirs paths) loadMigrating(name string, value any) (migrated bool, err error) {
	sealed, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, os.ErrNotExist
	}
	if err != nil {
		return false, invalidStorage
	}
	if plain, unsealErr := storageSealer(sealed, false); unsealErr == nil {
		if !strict(plain, value) {
			return false, invalidStorage
		}
		return false, nil
	}
	if !decodeLegacyJSON(sealed, value) {
		return false, invalidStorage
	}
	return true, nil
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
