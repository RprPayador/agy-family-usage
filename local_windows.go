package main

import (
	"bytes"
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
	cache := filepath.Join(home, ".cache", "magpie")
	config := filepath.Join(home, ".config", "magpie")
	if allowLayoutEnvOverrides {
		if custom := os.Getenv("AGY_FAMILY_USAGE_DATA"); localPath(custom) {
			data = custom
		}
		if custom := os.Getenv("XDG_CACHE_HOME"); localPath(custom) {
			cache = filepath.Join(custom, "magpie")
		}
		if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
			config = filepath.Join(custom, "magpie")
		}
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
