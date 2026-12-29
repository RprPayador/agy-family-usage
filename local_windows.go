package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type lockHandle = windows.Handle

var (
	storageMigrationMu   sync.Mutex
	currentOwnerSIDsFunc = currentProcessOwnerSIDs
	fileOwnerSIDFunc     = pathOwnerSID
	fileAttributesFunc   = pathFileAttributes
	resolveFinalPathFunc = resolveFinalPath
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

func isPathNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func isWindowsNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func localPath(path string) bool {
	return filepath.IsAbs(path) && len(filepath.VolumeName(path)) == 2
}

func pathEqual(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func isUnderPath(path, base string) bool {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(base) == "" {
		return false
	}
	cp := filepath.Clean(path)
	cb := filepath.Clean(base)
	if strings.EqualFold(cp, cb) {
		return true
	}
	prefix := strings.ToLower(cb)
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(strings.ToLower(cp), prefix)
}

func stripExtendedPathPrefix(path string) string {
	if strings.HasPrefix(path, `\\?\`) && len(path) >= 6 && path[5] == ':' {
		return path[4:]
	}
	return path
}

// resolveFinalPath opens path with FILE_FLAG_BACKUP_SEMANTICS (without
// FILE_FLAG_OPEN_REPARSE_POINT) so NTFS resolves all symlinks and junctions
// along the path, then queries the normalized DOS final path via
// GetFinalPathNameByHandle. UNC and non-local final paths are rejected.
func resolveFinalPath(path string) (string, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(
		ptr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)

	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			resolved := stripExtendedPathPrefix(windows.UTF16ToString(buf[:n]))
			if !localPath(resolved) {
				return "", fmt.Errorf("%w: final path is not a local drive path", invalidStorage)
			}
			return filepath.Clean(resolved), nil
		}
		if n > windows.MAX_LONG_PATH {
			return "", fmt.Errorf("%w: final path exceeds maximum length", invalidStorage)
		}
		buf = make([]uint16, n)
	}
}

// canonicalDataDir normalizes dataDir by resolving symlinks, junctions, and 8.3
// short names along the longest existing ancestor prefix.
func canonicalDataDir(dataDir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(dataDir))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	cur := cleaned
	var suffix []string
	for {
		if resolved, err := resolveFinalPathFunc(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			cleaned = filepath.Clean(resolved)
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	return stripExtendedPathPrefix(cleaned)
}

func isDriveRoot(path string) bool {
	cleaned := filepath.Clean(path)
	vol := filepath.VolumeName(cleaned)
	if len(vol) != 2 {
		return false
	}
	return strings.EqualFold(cleaned, vol+string(filepath.Separator))
}

func matchesConfiguredDir(path, base string, under bool) bool {
	base = strings.TrimSpace(base)
	if !localPath(base) {
		return false
	}
	if under {
		if isUnderPath(path, base) {
			return true
		}
		if canonBase := canonicalDataDir(base); canonBase != "" && isUnderPath(path, canonBase) {
			return true
		}
		return false
	}
	if pathEqual(path, base) {
		return true
	}
	if canonBase := canonicalDataDir(base); canonBase != "" && pathEqual(path, canonBase) {
		return true
	}
	return false
}

func isPlatformCloudSyncPath(path string) bool {
	for _, key := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		if matchesConfiguredDir(path, os.Getenv(key), true) {
			return true
		}
	}
	return false
}

func isProtectedUserRootDir(path string) bool {
	if home, err := os.UserHomeDir(); err == nil && matchesConfiguredDir(path, home, false) {
		return true
	}
	for _, key := range []string{"APPDATA", "LOCALAPPDATA"} {
		if matchesConfiguredDir(path, os.Getenv(key), false) {
			return true
		}
	}
	return false
}

func isSystemOrPublicPath(path string) bool {
	for _, key := range []string{"SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "PUBLIC"} {
		if matchesConfiguredDir(path, os.Getenv(key), true) {
			return true
		}
	}
	return false
}

func isTempPath(path string) bool {
	for _, key := range []string{"TEMP", "TMP"} {
		if matchesConfiguredDir(path, os.Getenv(key), true) {
			return true
		}
	}
	return false
}

func isDirectTempDir(path string) bool {
	for _, key := range []string{"TEMP", "TMP"} {
		if matchesConfiguredDir(path, os.Getenv(key), false) {
			return true
		}
	}
	return false
}

func pathFileAttributes(path string) (uint32, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(ptr)
}

func pathOwnerSID(path string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return nil, invalidStorage
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, invalidStorage
	}
	return owner.Copy()
}

func tokenDefaultOwnerSID(token windows.Token) (*windows.SID, error) {
	n := uint32(64)
	for {
		buf := make([]byte, n)
		err := windows.GetTokenInformation(token, windows.TokenOwner, &buf[0], uint32(len(buf)), &n)
		if err == nil {
			owner := *(**windows.SID)(unsafe.Pointer(&buf[0]))
			if owner == nil {
				return nil, invalidStorage
			}
			return owner.Copy()
		}
		if err != windows.ERROR_INSUFFICIENT_BUFFER || n <= uint32(len(buf)) {
			return nil, err
		}
	}
}

func currentProcessOwnerSIDs() ([]*windows.SID, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return nil, invalidStorage
	}
	userSID, err := user.User.Sid.Copy()
	if err != nil {
		return nil, err
	}
	sids := []*windows.SID{userSID}
	if ownerSID, err := tokenDefaultOwnerSID(token); err == nil && ownerSID != nil && !ownerSID.Equals(userSID) {
		sids = append(sids, ownerSID)
	}
	return sids, nil
}

func verifyDirOwner(path string) error {
	allowedSIDs, err := currentOwnerSIDsFunc()
	if err != nil || len(allowedSIDs) == 0 {
		return invalidStorage
	}
	owner, err := fileOwnerSIDFunc(path)
	if err != nil || owner == nil {
		return invalidStorage
	}
	for _, allowed := range allowedSIDs {
		if allowed != nil && owner.Equals(allowed) {
			return nil
		}
	}
	return invalidStorage
}

func validateNearestExistingAncestor(cleaned string, blockTempSubdirs bool) error {
	cur := filepath.Dir(cleaned)
	for {
		pAttrs, pErr := fileAttributesFunc(cur)
		if pErr == nil {
			if pAttrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
				return fmt.Errorf("%w: non-directory component in data directory path", invalidStorage)
			}
			if isSystemOrPublicPath(cur) || isCloudSyncPath(cur) || (blockTempSubdirs && isTempPath(cur)) {
				return fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA parent directory is in a restricted location", invalidStorage)
			}
			resolved, evalErr := resolveFinalPathFunc(cur)
			if evalErr != nil || !localPath(resolved) {
				return fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA parent directory cannot be resolved to a local path", invalidStorage)
			}
			if isSystemOrPublicPath(resolved) || isCloudSyncPath(resolved) || (blockTempSubdirs && isTempPath(resolved)) {
				return fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA parent directory points to a restricted location", invalidStorage)
			}
			rAttrs, rErr := fileAttributesFunc(resolved)
			if rErr != nil || rAttrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
				return fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA parent directory is not a valid directory", invalidStorage)
			}
			return nil
		}
		if !isWindowsNotExist(pErr) {
			return fmt.Errorf("%w: failed to inspect data directory path", invalidStorage)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("%w: data directory parent path does not exist", invalidStorage)
		}
		cur = parent
	}
}

func validateCustomDataDir(raw string) (string, error) {
	if !localPath(raw) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be a local absolute path", invalidStorage)
	}
	cleaned := filepath.Clean(raw)
	canon := canonicalDataDir(cleaned)
	if isDriveRoot(cleaned) || (canon != "" && isDriveRoot(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be a drive root directory", invalidStorage)
	}
	if isProtectedUserRootDir(cleaned) || (canon != "" && isProtectedUserRootDir(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be user profile or AppData root directory", invalidStorage)
	}
	if isSystemOrPublicPath(cleaned) || (canon != "" && isSystemOrPublicPath(canon)) ||
		isTempPath(cleaned) || (canon != "" && isTempPath(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot point to a system, shared, or temp directory", invalidStorage)
	}
	if isCloudSyncPath(cleaned) || (canon != "" && isCloudSyncPath(canon)) {
		return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot point to a cloud-synced directory", invalidStorage)
	}
	attrs, err := fileAttributesFunc(cleaned)
	if err == nil {
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be an NTFS reparse point", invalidStorage)
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be a directory", invalidStorage)
		}
		resolved, evalErr := resolveFinalPathFunc(cleaned)
		if evalErr != nil || !localPath(resolved) {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA cannot be resolved to a local path", invalidStorage)
		}
		if isDriveRoot(resolved) || isProtectedUserRootDir(resolved) ||
			isSystemOrPublicPath(resolved) || isTempPath(resolved) || isCloudSyncPath(resolved) {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA resolves to a restricted location", invalidStorage)
		}
		if verifyDirOwner(cleaned) != nil {
			return "", fmt.Errorf("%w: AGY_FAMILY_USAGE_DATA must be owned by current user", invalidStorage)
		}
		return cleaned, nil
	}
	if !isWindowsNotExist(err) {
		return "", fmt.Errorf("%w: failed to inspect data directory path", invalidStorage)
	}
	if err := validateNearestExistingAncestor(cleaned, true); err != nil {
		return "", err
	}
	return cleaned, nil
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
	if custom := strings.TrimSpace(os.Getenv("AGY_FAMILY_USAGE_DATA")); custom != "" {
		validated, err := validateCustomDataDir(custom)
		if err != nil {
			return paths{}, err
		}
		data = validated
	}
	cache := filepath.Join(home, ".cache", "magpie")
	config := filepath.Join(home, ".config", "magpie")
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
	if !localPath(dir) {
		return invalidStorage
	}
	cleaned := filepath.Clean(dir)
	canon := canonicalDataDir(cleaned)
	if isDriveRoot(cleaned) || (canon != "" && isDriveRoot(canon)) ||
		isProtectedUserRootDir(cleaned) || (canon != "" && isProtectedUserRootDir(canon)) ||
		isSystemOrPublicPath(cleaned) || (canon != "" && isSystemOrPublicPath(canon)) ||
		isDirectTempDir(cleaned) || (canon != "" && isDirectTempDir(canon)) ||
		isCloudSyncPath(cleaned) || (canon != "" && isCloudSyncPath(canon)) {
		return invalidStorage
	}
	attrs, err := fileAttributesFunc(cleaned)
	if isWindowsNotExist(err) {
		if validateNearestExistingAncestor(cleaned, false) != nil {
			return invalidStorage
		}
		if os.MkdirAll(cleaned, 0700) != nil {
			return invalidStorage
		}
		attrs, err = fileAttributesFunc(cleaned)
	}
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return invalidStorage
	}
	resolved, evalErr := resolveFinalPathFunc(cleaned)
	if evalErr != nil || !localPath(resolved) {
		return invalidStorage
	}
	if isDriveRoot(resolved) || isProtectedUserRootDir(resolved) ||
		isSystemOrPublicPath(resolved) || isDirectTempDir(resolved) || isCloudSyncPath(resolved) {
		return invalidStorage
	}
	if verifyDirOwner(cleaned) != nil {
		return invalidStorage
	}
	if dataDirACL != nil {
		if dataDirACL(cleaned) != nil {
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
	if err != nil {
		return invalidStorage
	}
	if err := dirs.decodeProtectedWithErr(name, plain, value); err != nil {
		return err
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
	return decodeLocalJSON(plain, &marker) && marker.Version == storageSealVersion && marker.Sealed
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
		if err := dirs.decodeProtectedWithErr(name, plain, value); err != nil {
			return false, err
		}
		return false, nil
	}
	if dirs.isStorageEncrypted() {
		if refreshed, refreshErr := dirs.waitForPendingMigration(name); refreshErr == nil {
			if plain, unsealErr := storageSealer(refreshed, false); unsealErr == nil {
				if err := dirs.decodeProtectedWithErr(name, plain, value); err != nil {
					return false, err
				}
				return false, nil
			}
		}
		return false, invalidStorage
	}
	if _, envErr := inspectProtectedEnvelope(name, sealed); errors.Is(envErr, errNewerSchema) {
		return false, errNewerSchema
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
