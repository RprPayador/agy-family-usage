package main

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func writeWatchPID(handle lockHandle, text string) {
	if len(text) == 0 {
		return
	}
	var written uint32
	data := []byte(text)
	_ = windows.SetEndOfFile(handle)
	_ = windows.WriteFile(handle, data, &written, nil)
}

func agyRunning() bool {
	list, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(list)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var ownSession uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &ownSession) != nil {
		return false
	}
	for err = windows.Process32First(list, &entry); err == nil; err = windows.Process32Next(list, &entry) {
		name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if name != "agy.exe" && name != "antigravity.exe" {
			continue
		}
		var session uint32
		if windows.ProcessIdToSessionId(entry.ProcessID, &session) == nil && session == ownSession {
			return true
		}
	}
	return false
}
