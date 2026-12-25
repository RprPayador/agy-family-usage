//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	darwinSecurityBinary = "/usr/bin/security"
)

// darwinSecurityRunner executes `/usr/bin/security` commands; overridable in tests.
var darwinSecurityRunner = runDarwinSecurity

func runDarwinSecurity(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, exitCode int, err error) {
	cmd := exec.CommandContext(ctx, darwinSecurityBinary, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &outBuf, limit: 8 << 10}
	cmd.Stderr = &limitedWriter{buffer: &errBuf, limit: 8 << 10}
	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return outBuf.Bytes(), errBuf.Bytes(), exitCode, err
}

type darwinKeyStore struct{}

func newPlatformKeyStore() storageKeyStore {
	return darwinKeyStore{}
}

func findDarwinKeychainAccount(account string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, stderr, exitCode, err := darwinSecurityRunner(
		ctx,
		nil,
		"find-generic-password",
		"-s", storageKeyService,
		"-a", account,
		"-w",
	)
	if err != nil {
		errText := strings.ToLower(string(stderr))
		if exitCode == 44 || strings.Contains(errText, "could not be found") || strings.Contains(errText, "errsecitemnotfound") {
			return nil, errKeyNotFound
		}
		return nil, fmt.Errorf("%w: macOS Keychain lookup failed", invalidStorage)
	}
	return parseHexMasterKey(stdout)
}

func (darwinKeyStore) loadKey(dataDir string) ([]byte, error) {
	account := storageKeyAccount(dataDir)
	key, err := findDarwinKeychainAccount(account)
	if errors.Is(err, errKeyNotFound) && account != storageKeyLegacyAccount && isDefaultDataDir(dataDir) {
		return findDarwinKeychainAccount(storageKeyLegacyAccount)
	}
	return key, err
}

func (darwinKeyStore) createKey(dataDir string) ([]byte, error) {
	key, err := generateRandomKey()
	if err != nil {
		return nil, err
	}
	hexKey := hex.EncodeToString(key)
	account := storageKeyAccount(dataDir)
	// Pipe the add-generic-password command via `security -i` stdin so the
	// master key never appears in process command-line arguments (`ps`).
	// `-T /usr/bin/security` trusts `/usr/bin/security` non-interactively,
	// avoiding background prompts even after auto-updates move the plugin
	// binary into `plugin-updates/`.
	script := fmt.Sprintf(
		"add-generic-password -s %s -a %s -l %s -T %s -w %s\n",
		storageKeyService,
		account,
		storageKeyLabel,
		darwinSecurityBinary,
		hexKey,
	)
	scriptBytes := []byte(script)
	defer zeroBytes(scriptBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, stderr, exitCode, runErr := darwinSecurityRunner(ctx, scriptBytes, "-i")
	if runErr != nil {
		zeroBytes(key)
		errText := strings.ToLower(string(stderr))
		if exitCode == 45 || strings.Contains(errText, "already exists") || strings.Contains(errText, "errsecduplicateitem") {
			return nil, errKeyExists
		}
		return nil, fmt.Errorf("%w: macOS Keychain store failed", invalidStorage)
	}
	return key, nil
}

func deleteDarwinKeychainAccount(account string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, _ = darwinSecurityRunner(
		ctx,
		nil,
		"delete-generic-password",
		"-s", storageKeyService,
		"-a", account,
	)
}

func (darwinKeyStore) deleteKey(dataDir string) error {
	account := storageKeyAccount(dataDir)
	deleteDarwinKeychainAccount(account)
	if account != storageKeyLegacyAccount && isDefaultDataDir(dataDir) {
		deleteDarwinKeychainAccount(storageKeyLegacyAccount)
	}
	return nil
}

func parseHexMasterKey(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) != masterKeySize*2 {
		return nil, fmt.Errorf("%w: malformed master key in Keychain", invalidStorage)
	}
	key, err := hex.DecodeString(string(trimmed))
	if err != nil || len(key) != masterKeySize {
		return nil, fmt.Errorf("%w: invalid master key encoding in Keychain", invalidStorage)
	}
	return key, nil
}
