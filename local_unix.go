//go:build darwin || linux

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

type lockHandle = *os.File

func localPath(path string) bool {
	return filepath.IsAbs(path)
}

func pathEqual(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func layout() (paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || !localPath(home) {
		return paths{}, invalidStorage
	}
	var roaming, local string
	if runtime.GOOS == "darwin" {
		appSupport := filepath.Join(home, "Library", "Application Support")
		roaming = appSupport
		local = appSupport
	} else {
		roaming = filepath.Join(home, ".config")
		if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
			roaming = custom
		}
		local = filepath.Join(home, ".local", "share")
		if custom := os.Getenv("XDG_DATA_HOME"); localPath(custom) {
			local = custom
		}
	}
	defaultData := filepath.Join(local, "agy-family-usage")
	data := defaultData
	if custom := os.Getenv("AGY_FAMILY_USAGE_DATA"); localPath(custom) {
		data = custom
	}
	cache := filepath.Join(home, ".cache", "magpie")
	if custom := os.Getenv("XDG_CACHE_HOME"); localPath(custom) {
		cache = filepath.Join(custom, "magpie")
	}
	config := filepath.Join(home, ".config", "magpie")
	if custom := os.Getenv("XDG_CONFIG_HOME"); localPath(custom) {
		config = filepath.Join(custom, "magpie")
	}
	return paths{home: home, roaming: roaming, local: local, data: data, defaultData: defaultData, cache: cache, config: config}, nil
}

// save persists state files with owner-only permissions (0600 inside a 0700
// directory) to avoid repeated macOS Keychain prompts during background syncs.
func (dirs paths) save(name string, value any) error {
	if os.MkdirAll(dirs.data, 0700) != nil {
		return invalidStorage
	}
	data, err := json.Marshal(value)
	if err != nil {
		return invalidStorage
	}
	return writeAtomicMode(filepath.Join(dirs.data, name), data, 0600)
}

func (dirs paths) load(name string, value any) error {
	plain, err := readFile(filepath.Join(dirs.data, name), 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil || !strict(plain, value) {
		return invalidStorage
	}
	return nil
}

// lock takes an exclusive per-user lock so only one sync runs at a time.
func (dirs paths) lock() (lockHandle, error) {
	return dirs.lockNamed("sync.lock")
}

func closeLock(handle lockHandle) {
	if handle == nil {
		return
	}
	_ = syscall.Flock(int(handle.Fd()), syscall.LOCK_UN)
	_ = handle.Close()
}

func (dirs paths) lockNamed(file string) (lockHandle, error) {
	if os.MkdirAll(dirs.data, 0700) != nil {
		return nil, invalidStorage
	}
	path := filepath.Join(dirs.data, file)
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(handle.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = handle.Close()
		return nil, err
	}
	return handle, nil
}
