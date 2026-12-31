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
	if !dirs.hasAnyMembership() || !dirs.enabled() {
		return
	}
	handle, err := dirs.lockNamed("watch.lock")
	if err == nil {
		closeLock(handle)
		spawnWatch()
	}
}

const desktopProofWatchInterval = 30 * time.Second

var (
	watchAgyRunning       = agyRunning
	watchPersistDesktopFn = func(dirs paths, now time.Time, seenLogs map[string]desktopLogStamp) error {
		return dirs.persistDesktopLogProofs(now, seenLogs)
	}
)

type desktopProofWatcher struct {
	wasActive   bool
	lastPersist time.Time
	seenLogs    map[string]desktopLogStamp
}

// step triggers periodic desktop direct-log proof persistence while AGY is active
// and performs a final flush on active true -> false transitions so calls completed
// within <30s before desktop exit/restart are preserved.
func (w *desktopProofWatcher) step(dirs paths, active bool, now time.Time) bool {
	if w.seenLogs == nil {
		w.seenLogs = map[string]desktopLogStamp{}
	}
	shouldPersist := false
	if active {
		if w.lastPersist.IsZero() || now.Sub(w.lastPersist) >= desktopProofWatchInterval {
			shouldPersist = true
		}
	} else if w.wasActive {
		shouldPersist = true
	}
	w.wasActive = active
	if !shouldPersist {
		return false
	}
	_ = watchPersistDesktopFn(dirs, now, w.seenLogs)
	w.lastPersist = now
	return true
}

func (dirs paths) watchNeedsRestart(statusUpdate string) bool {
	return dirs.watchNeedsRestartBeyond(statusUpdate, "")
}

func (dirs paths) watchNeedsRestartBeyond(statusUpdate, skipVersion string) bool {
	baseline := version
	if familyupdate.Newer(skipVersion, baseline) {
		baseline = skipVersion
	}
	return familyupdate.Newer(statusUpdate, baseline) ||
		familyupdate.Newer(dirs.engine().ActiveVersion(), baseline) ||
		familyupdate.Newer(dirs.detectInstalledUpgrade(), baseline)
}

func (dirs paths) watch() {
	dirs.watchWithSkipVersion("")
}

func (dirs paths) watchWithSkipVersion(skipVersion string) {
	dirs.watchLoop(skipVersion, 3*time.Second, spawnWatch, nil)
}

func (dirs paths) watchLoop(skipVersion string, tickInterval time.Duration, spawn func(), stopCh <-chan struct{}) {
	handle, err := dirs.lockNamed("watch.lock")
	if err != nil {
		return
	}
	recordWatchPID(handle, os.Getpid())
	restart := false
	defer func() {
		closeLock(handle)
		if restart && spawn != nil {
			spawn()
		}
	}()
	if tickInterval <= 0 {
		tickInterval = 3 * time.Second
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	lastActive := time.Now()
	var desktopWatcher desktopProofWatcher
	for {
		now := time.Now()
		if _, err := os.Stat(filepath.Join(dirs.data, authorizationFile)); err != nil || !dirs.enabled() {
			return
		}
		if dirs.watchNeedsRestartBeyond("", skipVersion) {
			restart = true
			return
		}
		active := watchAgyRunning()
		if active {
			lastActive = now
		}
		desktopWatcher.step(dirs, active, now)
		if dirs.due(now) {
			status := dirs.syncRun(false)
			if dirs.watchNeedsRestartBeyond(status.Update, skipVersion) {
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
		if stopCh == nil {
			<-ticker.C
		} else {
			select {
			case <-ticker.C:
			case <-stopCh:
				return
			}
		}
	}
}

// recordWatchPID keeps the active watcher PID inside the lock file for diagnostics.
func recordWatchPID(handle lockHandle, pid int) {
	if pid <= 0 {
		return
	}
	writeWatchPID(handle, strconv.Itoa(pid)+"\n")
}
