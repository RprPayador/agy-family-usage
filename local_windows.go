package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type lockHandle = windows.Handle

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
	if custom := os.Getenv("XDG_CACHE_HOME"); localPath(custom) {
		cache = filepath.Join(custom, "magpie")
	}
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
	if err != nil || !strict(plain, value) {
		return invalidStorage
	}
	return nil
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
