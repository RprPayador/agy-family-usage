package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
	"golang.org/x/sys/windows"
)

func (dirs paths) enabled() bool {
	configDir := filepath.Join(dirs.home, ".gemini", "config")
	var manifest struct {
		Name     string
		Disabled bool
	}
	if !readJSON(filepath.Join(configDir, "plugins", "agy-usage", "plugin.json"), 32<<10, &manifest) ||
		manifest.Name != "agy-usage" || manifest.Disabled {
		return false
	}
	var config struct {
		Plugins map[string]struct{ Enabled *bool }
	}
	configPath := filepath.Join(configDir, "config.json")
	if !readJSON(configPath, 512<<10, &config) {
		_, err := os.Stat(configPath)
		return os.IsNotExist(err)
	}
	enabled := config.Plugins["agy-usage"].Enabled
	return enabled == nil || *enabled
}

func (dirs paths) startWatch() {
	var member membership
	if dirs.load(authorizationFile, &member) != nil || !dirs.enabled() {
		return
	}
	handle, err := dirs.lockNamed("watch.lock")
	if err == nil {
		closeLock(handle)
		spawnWatch()
	}
}

func (dirs paths) watch() {
	handle, err := dirs.lockNamed("watch.lock")
	if err != nil {
		return
	}
	restart := false
	defer func() {
		closeLock(handle)
		if restart {
			spawnWatch()
		}
	}()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	var lastActive = time.Now()
	for {
		now := time.Now()
		if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); err != nil || !dirs.enabled() {
			return
		}
		active := agyRunning()
		if active {
			lastActive = now
		}
		if dirs.due(now) {
			status := dirs.syncRun(false)
			if familyupdate.Newer(status.Update, version) {
				restart = true
				return
			}
			if !active && status.State != "offline" && status.State != "busy" && now.Sub(lastActive) >= 15*time.Second {
				return
			}
		}
		if !active && now.Sub(lastActive) > time.Hour+time.Minute {
			return
		}
		<-ticker.C
	}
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
