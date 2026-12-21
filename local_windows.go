package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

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
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, invalidStorage
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, invalidStorage
	}
	return data, nil
}

func readJSON(path string, limit int64, value any) bool {
	data, err := readFile(path, limit)
	return err == nil && json.Unmarshal(data, value) == nil
}

func writeAtomic(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".agy-usage-*")
	if err != nil {
		return invalidStorage
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}
	if temp.Close() != nil || err != nil || os.Rename(temp.Name(), path) != nil {
		return invalidStorage
	}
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

// lock takes an exclusive per-user lock so only one sync runs at a time.
func (dirs paths) lock() (windows.Handle, error) {
	return dirs.lockNamed("sync.lock")
}

func closeLock(handle windows.Handle) {
	_ = windows.CloseHandle(handle)
}

func (dirs paths) lockNamed(file string) (windows.Handle, error) {
	if os.MkdirAll(dirs.data, 0700) != nil {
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
