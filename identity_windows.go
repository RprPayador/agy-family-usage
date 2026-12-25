package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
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
// If an environment sign-in override (agyEnvSignIns) is active, it refuses to
// treat the stored credential as the active identity.
func readIdentity() string {
	if detectEnvSignInOverride(environSource()) != "" {
		return ""
	}
	for _, target := range []string{"gemini:antigravity-unified", "gemini:antigravity"} {
		if login := readCredential(target); login != "" {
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
