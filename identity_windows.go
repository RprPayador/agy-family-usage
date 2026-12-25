package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsUnifiedTarget = "gemini:antigravity-unified"
	windowsLegacyTarget  = "gemini:antigravity"
)

type credential struct {
	Flags, Kind     uint32
	Target, Comment *uint16
	Written         windows.Filetime
	Size            uint32
	Data            *byte
}

// readIdentity returns the signed-in AGY account email from Windows Credential
// Manager. Only the email is read; tokens and writer IDs are never inspected.
// CLI-only environment overrides (agyEnvSignIns) are enforced on CLI paths via
// cliLogin() so Antigravity Desktop keyring attribution is not cleared.
func readIdentity() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	flagPath := filepath.Join(home, ".gemini", "antigravity-unified-session")
	return readIdentitySlots(flagPath, os.Stat, readCredential)
}

func readIdentitySlots(flagPath string, stat func(string) (os.FileInfo, error), read func(string) string) string {
	if flagPath == "" || stat == nil || read == nil {
		return ""
	}
	targets := []string{windowsLegacyTarget, windowsUnifiedTarget}
	_, err := stat(flagPath)
	switch {
	case err == nil:
		targets = []string{windowsUnifiedTarget, windowsLegacyTarget}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return ""
	}
	for _, target := range targets {
		if login := read(target); login != "" {
			return login
		}
	}
	return ""
}

func readCredential(name string) string {
	library := windows.NewLazySystemDLL("advapi32.dll")
	target, _ := windows.UTF16PtrFromString(name)
	var record *credential
	ok, _, _ := library.NewProc("CredReadW").Call(uintptr(unsafe.Pointer(target)), 1, 0, uintptr(unsafe.Pointer(&record)))
	if ok == 0 || record == nil {
		return ""
	}
	defer library.NewProc("CredFree").Call(uintptr(unsafe.Pointer(record)))
	if record.Data == nil || record.Size == 0 || record.Size > 64<<10 {
		return ""
	}
	return parseLogin(unsafe.Slice(record.Data, record.Size))
}
