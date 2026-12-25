package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type lockHandle = windows.Handle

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

// lock takes an exclusive per-user lock so only one sync runs at a time.
func (dirs paths) lock() (lockHandle, error) {
	return dirs.lockNamed("sync.lock")
}

func closeLock(handle lockHandle) {
	_ = windows.CloseHandle(handle)
}

func (dirs paths) lockNamed(file string) (lockHandle, error) {
	if ensureDataDir(dirs.data) != nil {
		return 0, invalidStorage
	}
	name, err := windows.UTF16PtrFromString(filepath.Join(dirs.data, file))
	if err != nil {
		return 0, invalidStorage
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, err
	}
	return handle, nil
}
