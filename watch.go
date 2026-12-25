package main

import (
	"os"
	"path/filepath"
	"strconv"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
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

const desktopProofWatchInterval = 30 * time.Second

func (dirs paths) watch() {
	handle, err := dirs.lockNamed("watch.lock")
	if err != nil {
		return
	}
	recordWatchPID(handle, os.Getpid())
	restart := false
	defer func() {
		closeLock(handle)
		if restart {
			spawnWatch()
		}
	}()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	lastActive := time.Now()
	var lastDesktopPersist time.Time
	seenDesktopLogs := map[string]desktopLogStamp{}
	for {
		now := time.Now()
		if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); err != nil || !dirs.enabled() {
			return
		}
		active := agyRunning()
		if active {
			lastActive = now
			if lastDesktopPersist.IsZero() || now.Sub(lastDesktopPersist) >= desktopProofWatchInterval {
				_ = dirs.persistDesktopLogProofs(now, seenDesktopLogs)
				lastDesktopPersist = now
			}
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

// recordWatchPID keeps the active watcher PID inside the lock file for diagnostics.
func recordWatchPID(handle lockHandle, pid int) {
	if pid <= 0 {
		return
	}
	writeWatchPID(handle, strconv.Itoa(pid)+"\n")
}
