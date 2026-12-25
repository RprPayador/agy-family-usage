//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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
// If an environment sign-in override (agyEnvSignIns) is active, it refuses to
// treat the stored credential as the active identity.
func readIdentity() string {
	if detectEnvSignInOverride(environSource()) != "" {
		return ""
	}
	targets := []string{agyKeychainUnified, agyKeychainLegacy}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		flag := filepath.Join(home, ".gemini", agyKeychainUnified+"-session")
		if _, statErr := os.Stat(flag); os.IsNotExist(statErr) {
			targets = []string{agyKeychainLegacy, agyKeychainUnified}
		}
	}
	for _, account := range targets {
		if raw := readKeychainItem(agyKeychainService, account); len(raw) > 0 {
			if login := parseLogin(raw); login != "" {
				return login
			}
		}
	}
	return ""
}

func readKeychainItem(service, account string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w")
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &out, limit: 64 << 10}
	if err := cmd.Run(); err != nil {
		return nil
	}
	return decodeKeychainText(bytes.TrimSpace(out.Bytes()))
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
