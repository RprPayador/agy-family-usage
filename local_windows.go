package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type lockHandle = windows.Handle

var storageMigrationMu sync.Mutex

func isTransientIOConflict(err error) bool {
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return false
	}
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, os.ErrPermission)
}

func isPathNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func localPath(path string) bool {
	return filepath.IsAbs(path) && len(filepath.VolumeName(path)) == 2
}

func pathEqual(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func layout() (paths, error) {
	home, err := os.UserHomeDir()
	roaming := os.Getenv("APPDATA")
	local := os.Getenv("LOCALAPPDATA")
	if err != nil || !localPath(home) || !localPath(roaming) || !localPath(local) {
		return paths{}, invalidStorage
	}
	defaultData := filepath.Join(local, "agy-family-usage")
	data := defaultData
	if custom := os.Getenv("AGY_FAMILY_USAGE_DATA"); localPath(custom) {
		data = custom
	}
	cache := filepath.Join(home, ".cache", "magpie")
	config := filepath.Join(home, ".config", "magpie")
	if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
		config = filepath.Join(custom, "magpie")
	}
	return paths{home: home, roaming: roaming, local: local, data: data, defaultData: defaultData, cache: cache, config: config}, nil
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

func platformSeal(data []byte, encrypt bool) ([]byte, error) {
	return protect(data, encrypt)
}

// platformDataDirACL restricts dirs.data with a protected DACL granting full
// access only to the current Windows user SID.
func platformDataDirACL(dir string) error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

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
	if err != nil || !dirs.decodeProtected(name, plain, value) {
		return invalidStorage
	}
	return nil
}

func (dirs paths) writeStorageSeal() error {
	return dirs.save(storageSealFile, newStorageSealMarker())
}

func (dirs paths) hasValidStorageSeal() bool {
	raw, err := readFile(filepath.Join(dirs.data, storageSealFile), maxProtectedFileBytes)
	if err != nil {
		return false
	}
	plain, err := storageSealer(raw, false)
	if err != nil {
		return false
	}
	var marker storageSealMarker
	return strict(plain, &marker) && marker.Version == storageSealVersion && marker.Sealed
}

// isStorageEncrypted reports whether dataDir has already entered encrypted mode.
// Once true, plaintext fallback and legacy migration are permanently disabled.
func (dirs paths) isStorageEncrypted() bool {
	if dirs.hasValidStorageSeal() {
		return true
	}
	for _, name := range protectedStorageFiles {
		raw, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
		if err != nil {
			continue
		}
		if _, unsealErr := storageSealer(raw, false); unsealErr == nil {
			return true
		}
	}
	return false
}

// migrateLegacyStorage upgrades a validated legacy plaintext directory in one
// shot under an exclusive leaf lock, encrypting primaryName and any remaining
// valid legacy plaintext files before writing the one-way storage seal marker.
func (dirs paths) migrateLegacyStorage(primaryName string, primaryValue any) error {
	plainCache := make(map[string][]byte)
	isSealed := func(name string, raw []byte) bool {
		if prev, ok := plainCache[name]; ok && bytes.Equal(prev, raw) {
			return false
		}
		_, err := storageSealer(raw, false)
		if err != nil {
			plainCache[name] = raw
			return false
		}
		delete(plainCache, name)
		return true
	}
	deadline := time.Now().Add(stateLockTimeout)
	for {
		storageMigrationMu.Lock()
		lockTimeout := max(time.Until(deadline), 0)
		unlock, err := dirs.lockExclusive(context.Background(), storageKeyLockFile, lockTimeout)
		if err != nil {
			storageMigrationMu.Unlock()
			if errors.Is(err, errLockTimeout) {
				return errLockTimeout
			}
			return invalidStorage
		}

		current, readErr := readFile(filepath.Join(dirs.data, primaryName), maxProtectedFileBytes)
		if errors.Is(readErr, os.ErrNotExist) {
			unlock()
			storageMigrationMu.Unlock()
			return nil
		}
		if readErr != nil {
			unlock()
			storageMigrationMu.Unlock()
			return invalidStorage
		}
		if isSealed(primaryName, current) {
			// Another process already migrated this file while we waited for the lock.
			unlock()
			storageMigrationMu.Unlock()
			return nil
		}
		if dirs.isStorageEncrypted() {
			unlock()
			storageMigrationMu.Unlock()
			return invalidStorage
		}

		unlockSecondary, secErr := dirs.tryLockSecondaryMigrationFiles(primaryName, isSealed)
		if errors.Is(secErr, errLockTimeout) {
			unlock()
			storageMigrationMu.Unlock()
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return errLockTimeout
			}
			time.Sleep(min(lockPollInterval, remaining))
			continue
		}
		if secErr != nil {
			unlock()
			storageMigrationMu.Unlock()
			return secErr
		}
		defer func() {
			unlockSecondary()
			unlock()
			storageMigrationMu.Unlock()
		}()
		break
	}

	if err := dirs.save(primaryName, primaryValue); err != nil {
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
		if isSealed(name, raw) {
			continue
		}
		if decoded, ok := decodeLegacyProtectedFile(name, raw); ok {
			if err := dirs.save(name, decoded); err != nil {
				return err
			}
		}
	}
	return dirs.writeStorageSeal()
}

// waitForPendingMigration blocks until any in-flight one-shot legacy migration
// completes, then re-reads name so concurrent readers do not fail mid-migration.
func (dirs paths) waitForPendingMigration(name string) ([]byte, error) {
	storageMigrationMu.Lock()
	unlock, err := dirs.lockExclusive(context.Background(), storageKeyLockFile, stateLockTimeout)
	if err != nil {
		storageMigrationMu.Unlock()
		return nil, invalidStorage
	}
	unlock()
	storageMigrationMu.Unlock()
	return readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
}

// loadMigrating loads a protected JSON ledger file via storageSealer. Only when
// the directory has not yet entered encrypted mode (for example, an existing
// Windows user upgrading from an earlier release that wrote plaintext JSON), it
// falls back to decoding a well-formed legacy JSON object and returns
// migrated=true so the caller can validate domain invariants and atomically
// re-encrypt and seal the directory. Once encrypted, plaintext files and
// corrupted files fail closed.
func (dirs paths) loadMigrating(name string, value any) (migrated bool, err error) {
	sealed, err := readFile(filepath.Join(dirs.data, name), maxProtectedFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, os.ErrNotExist
	}
	if err != nil {
		return false, invalidStorage
	}
	if plain, unsealErr := storageSealer(sealed, false); unsealErr == nil {
		if !dirs.decodeProtected(name, plain, value) {
			return false, invalidStorage
		}
		return false, nil
	}
	if dirs.isStorageEncrypted() {
		if refreshed, refreshErr := dirs.waitForPendingMigration(name); refreshErr == nil {
			if plain, unsealErr := storageSealer(refreshed, false); unsealErr == nil {
				if !dirs.decodeProtected(name, plain, value) {
					return false, invalidStorage
				}
				return false, nil
			}
		}
		return false, invalidStorage
	}
	if !decodeLegacyJSON(sealed, value) {
		return false, invalidStorage
	}
	return true, nil
}

func (dirs paths) unseal(_ string, raw []byte) ([]byte, error) {
	return storageSealer(raw, false)
}

var createLockFile = windows.CreateFile

func (dirs paths) openLockHandle(file string) (windows.Handle, error) {
	if ensureDataDir(dirs.data) != nil {
		return 0, invalidStorage
	}
	fullPath := filepath.Join(dirs.data, file)
	name, err := windows.UTF16PtrFromString(fullPath)
	if err != nil {
		return 0, invalidStorage
	}
	open := func() (windows.Handle, error) {
		var handle windows.Handle
		err := retryIOConflict(func() error {
			var openErr error
			handle, openErr = createLockFile(
				name,
				windows.GENERIC_READ|windows.GENERIC_WRITE,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_ALWAYS,
				windows.FILE_ATTRIBUTE_NORMAL,
				0,
			)
			return openErr
		})
		return handle, err
	}
	handle, err := open()
	if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, os.ErrNotExist) {
		if ensureDataDir(dirs.data) != nil {
			return 0, invalidStorage
		}
		handle, err = open()
	}
	if err != nil {
		return 0, err
	}
	return handle, nil
}

func closeLock(handle lockHandle) {
	if handle == 0 {
		return
	}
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

// lockNamed acquires a non-blocking exclusive file lock immediately.
// Used by watch.lock singleton detection and syncRun deduplication.
func (dirs paths) lockNamed(file string) (lockHandle, error) {
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return 0, err
	}
	acquired, err := tryLockFileEx(handle, true)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return 0, err
	}
	if !acquired {
		_ = windows.CloseHandle(handle)
		return 0, errLockTimeout
	}
	return handle, nil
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
			return func() { closeLock(handle) }, nil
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
