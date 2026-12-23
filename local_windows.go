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
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ioRetryTries = 50
	ioRetryPause = 10 * time.Millisecond
	ioGoneTries  = 15
	ioGonePause  = time.Millisecond
	staleTempAge = 10 * time.Minute

	desktopLockTimeout = 3 * time.Second
	stateLockTimeout   = 10 * time.Second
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
	errLockTimeout = errors.New("busy")

	renameFile = os.Rename
	lstatFile  = os.Lstat
	openFile   = os.Open
	sleepRetry = time.Sleep
	ioNow      = time.Now
)

func isTransientIOConflict(err error) bool {
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return false
	}
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, os.ErrPermission)
}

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
	for i := 0; err != nil && errors.Is(err, os.ErrNotExist) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) && i < ioGoneTries; i++ {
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
	home, roaming, local, data, cache, config string
}

func localPath(path string) bool {
	return filepath.IsAbs(path) && len(filepath.VolumeName(path)) == 2
}

func layout() (paths, error) {
	home, err := os.UserHomeDir()
	roaming := os.Getenv("APPDATA")
	local := os.Getenv("LOCALAPPDATA")
	if err != nil || !localPath(home) || !localPath(roaming) || !localPath(local) {
		return paths{}, invalidStorage
	}
	data := filepath.Join(local, "agy-family-usage")
	if custom := os.Getenv("AGY_FAMILY_USAGE_DATA"); localPath(custom) {
		data = custom
	}
	cache := filepath.Join(home, ".cache", "magpie")
	if custom := os.Getenv("XDG_CACHE_HOME"); localPath(custom) {
		cache = filepath.Join(custom, "magpie")
	}
	config := filepath.Join(home, ".config", "magpie")
	if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
		config = filepath.Join(custom, "magpie")
	}
	return paths{home: home, roaming: roaming, local: local, data: data, cache: cache, config: config}, nil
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
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".agy-usage-*")
	if err != nil {
		return invalidStorage
	}
	tempPath := temp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tempPath)
		}
	}()
	_, err = temp.Write(data)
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
	removeStaleTemps(dir, ".agy-usage-", staleTempAge)
	return nil
}

func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	return writeAtomic(path, data)
}

func protect(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, invalidStorage
	}
	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var output windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
	}
	if err != nil {
		return nil, invalidStorage
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return bytes.Clone(unsafe.Slice(output.Data, output.Size)), nil
}

func (dirs paths) save(name string, value any) error {
	if os.MkdirAll(dirs.data, 0700) != nil {
		return invalidStorage
	}
	data, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	sealed, err := protect(data, true)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dirs.data, name), sealed)
}

func (dirs paths) load(name string, value any) error {
	sealed, err := readFile(filepath.Join(dirs.data, name), 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return invalidStorage
	}
	plain, err := protect(sealed, false)
	if err != nil || !strict(plain, value) {
		return invalidStorage
	}
	return nil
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

// lock takes a non-blocking exclusive per-user lock so only one sync runs at a time.
func (dirs paths) lock() (func(), error) {
	return dirs.tryLockNamed(syncLockFile)
}

func (dirs paths) openLockHandle(file string) (windows.Handle, error) {
	fullPath := filepath.Join(dirs.data, file)
	name, err := windows.UTF16PtrFromString(fullPath)
	if err != nil {
		return 0, invalidStorage
	}
	open := func() (windows.Handle, error) {
		return windows.CreateFile(
			name,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil,
			windows.OPEN_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
	}
	handle, err := open()
	if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, os.ErrNotExist) {
		if os.MkdirAll(dirs.data, 0700) != nil {
			return 0, invalidStorage
		}
		handle, err = open()
	}
	if err != nil {
		return 0, err
	}
	return handle, nil
}

func unlockHandle(handle windows.Handle) {
	_ = windows.UnlockFileEx(handle, 0, 1, 0, new(windows.Overlapped))
	_ = windows.CloseHandle(handle)
}

func tryLockFileEx(handle windows.Handle, exclusive bool) (bool, error) {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err := windows.LockFileEx(handle, flags, 0, 1, 0, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

// tryLockNamed acquires a non-blocking exclusive file lock immediately.
// Used by watch.lock singleton detection and syncRun deduplication.
func (dirs paths) tryLockNamed(file string) (func(), error) {
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return nil, err
	}
	acquired, err := tryLockFileEx(handle, true)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if !acquired {
		_ = windows.CloseHandle(handle)
		return nil, errLockTimeout
	}
	return func() { unlockHandle(handle) }, nil
}

// lockFile acquires a blocking exclusive or shared lock using windows.LockFileEx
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
		acquired, err := tryLockFileEx(handle, exclusive)
		if err != nil {
			_ = windows.CloseHandle(handle)
			return nil, err
		}
		if acquired {
			return func() { unlockHandle(handle) }, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			_ = windows.CloseHandle(handle)
			return nil, errLockTimeout
		}
		wait := min(lockPollInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = windows.CloseHandle(handle)
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (dirs paths) lockExclusive(ctx context.Context, file string, timeout time.Duration) (func(), error) {
	return dirs.lockFile(ctx, file, true, timeout)
}

func (dirs paths) lockShared(ctx context.Context, file string, timeout time.Duration) (func(), error) {
	return dirs.lockFile(ctx, file, false, timeout)
}
