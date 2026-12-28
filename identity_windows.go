package main

import (
	"errors"
	"os"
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
	return resolveIdentity(
		windowsUnifiedTarget,
		windowsLegacyTarget,
		os.UserHomeDir,
		os.Stat,
		readCredential,
	)
}

func readCredential(name string) ([]byte, error) {
	target, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, errIdentitySlotRead
	}
	library := windows.NewLazySystemDLL("advapi32.dll")
	var record *credential
	ok, _, callErr := library.NewProc("CredReadW").Call(uintptr(unsafe.Pointer(target)), 1, 0, uintptr(unsafe.Pointer(&record)))
	if ok == 0 {
		return nil, classifyWindowsCredentialError(callErr)
	}
	if record == nil {
		return nil, errIdentitySlotRead
	}
	defer library.NewProc("CredFree").Call(uintptr(unsafe.Pointer(record)))
	if record.Size > maxIdentityBytes {
		return nil, errIdentitySlotRead
	}
	if record.Data == nil || record.Size == 0 {
		return []byte{}, nil
	}
	return append([]byte(nil), unsafe.Slice(record.Data, record.Size)...), nil
}

func classifyWindowsCredentialError(callErr error) error {
	if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
		return errIdentitySlotNotFound
	}
	return errIdentitySlotRead
}
