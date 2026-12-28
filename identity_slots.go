package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	identityFlagDir     = ".gemini"
	identityUnifiedFlag = "antigravity-unified-session"
	maxIdentityBytes    = 64 << 10
)

var (
	errIdentitySlotNotFound = errors.New("identity slot not found")
	errIdentitySlotRead     = errors.New("identity slot read failed")
)

// resolveIdentity determines the active AGY keyring slot from the unified
// session flag under the user's home directory, failing closed if the home
// directory or flag status cannot be determined.
func resolveIdentity(
	unifiedTarget, legacyTarget string,
	homeDir func() (string, error),
	stat func(string) (os.FileInfo, error),
	read func(string) ([]byte, error),
) string {
	if homeDir == nil || stat == nil || read == nil {
		return ""
	}
	home, err := homeDir()
	if err != nil || home == "" {
		return ""
	}
	flagPath := filepath.Join(home, identityFlagDir, identityUnifiedFlag)
	return readIdentitySlots(flagPath, unifiedTarget, legacyTarget, stat, read)
}

// readIdentitySlots reads the primary keyring slot indicated by flagPath and
// falls back to the secondary slot only when the primary slot explicitly
// reports errIdentitySlotNotFound. Credential parsing happens once outside the
// fallback check so rejected, empty, or malformed primary records fail closed
// instead of falling back to a stale secondary account.
func readIdentitySlots(
	flagPath, unifiedTarget, legacyTarget string,
	stat func(string) (os.FileInfo, error),
	read func(string) ([]byte, error),
) string {
	if flagPath == "" || unifiedTarget == "" || legacyTarget == "" || stat == nil || read == nil {
		return ""
	}
	first, second := legacyTarget, unifiedTarget
	_, err := stat(flagPath)
	switch {
	case err == nil:
		first, second = unifiedTarget, legacyTarget
	case errors.Is(err, fs.ErrNotExist):
	default:
		return ""
	}
	raw, err := read(first)
	if errors.Is(err, errIdentitySlotNotFound) {
		raw, err = read(second)
	}
	if err != nil {
		return ""
	}
	return parseLogin(raw)
}

// classifyDarwinSecurityError maps a failed `/usr/bin/security` invocation to
// errIdentitySlotNotFound only on exit code 44 (errSecItemNotFound). Timeouts,
// keychain refusals (exit codes 51 and 128), oversized output errors, and all
// other failures return errIdentitySlotRead to block secondary-slot fallback.
func classifyDarwinSecurityError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return errIdentitySlotRead
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 44 {
		return errIdentitySlotNotFound
	}
	return errIdentitySlotRead
}
