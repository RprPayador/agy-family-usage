package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
)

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
// on Windows; AEAD envelope + owner-only mode on Unix) that tests can replace
// to verify encryption, tamper fail-closed behavior, and directory ACL enforcement.
var (
	storageSealer = platformSeal
	dataDirACL    = platformDataDirACL
)

const maxProtectedFileBytes = 32 << 20

func decodeLegacyJSON(data []byte, target any) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	return decodeResponse(trimmed, target)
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
	return writeAtomicMode(path, data, 0600)
}

func writeAtomicMode(path string, data []byte, mode os.FileMode) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".agy-usage-*")
	if err != nil {
		return invalidStorage
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Chmod(mode)
	}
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
