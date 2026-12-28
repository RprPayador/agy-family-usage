//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"time"
)

const (
	agyKeychainService = "gemini"
	agyKeychainUnified = "antigravity-unified"
	agyKeychainLegacy  = "antigravity"
)

// readIdentity returns the signed-in AGY account email from the macOS login
// Keychain via `security find-generic-password`. Only the email is extracted;
// tokens and writer IDs are never logged or returned.
// CLI-only environment overrides (agyEnvSignIns) are enforced on CLI paths via
// cliLogin() so Antigravity Desktop keyring attribution is not cleared.
func readIdentity() string {
	return resolveIdentity(
		agyKeychainUnified,
		agyKeychainLegacy,
		os.UserHomeDir,
		os.Stat,
		func(account string) ([]byte, error) {
			return readKeychainItem(agyKeychainService, account)
		},
	)
}

func readKeychainItem(service, account string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w")
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &out, limit: maxIdentityBytes}
	if err := cmd.Run(); err != nil {
		return nil, classifyDarwinSecurityError(ctx, err)
	}
	return decodeKeychainText(bytes.TrimSpace(out.Bytes())), nil
}

// decodeKeychainText reverses `security find-generic-password -w` emitting hex
// when the stored value contains non-printable characters such as newlines.
func decodeKeychainText(out []byte) []byte {
	if len(out) == 0 || len(out)%2 != 0 || out[0] == '{' {
		return out
	}
	decoded, err := hex.DecodeString(string(out))
	if err != nil {
		return out
	}
	if json.Valid(decoded) || bytes.HasPrefix(decoded, []byte("go-keyring-")) {
		return decoded
	}
	return out
}
