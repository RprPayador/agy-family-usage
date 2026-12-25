//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type lockHandle = *os.File

func isTransientIOConflict(error) bool { return false }

func isPathNotFound(error) bool { return false }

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

func closeLock(handle lockHandle) {
	if handle == nil {
		return
	}
	_ = syscall.Flock(int(handle.Fd()), syscall.LOCK_UN)
	_ = handle.Close()
}

func (dirs paths) openLockHandle(file string) (*os.File, error) {
	if os.MkdirAll(dirs.data, 0700) != nil {
		return nil, invalidStorage
	}
	return os.OpenFile(filepath.Join(dirs.data, file), os.O_CREATE|os.O_RDWR, 0600)
}

func tryFlock(handle *os.File, exclusive bool) (bool, error) {
	how := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		how = syscall.LOCK_EX | syscall.LOCK_NB
	}
	err := syscall.Flock(int(handle.Fd()), how)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

func (dirs paths) lockNamed(file string) (lockHandle, error) {
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return nil, err
	}
	acquired, err := tryFlock(handle, true)
	if err != nil {
		_ = handle.Close()
		return nil, err
	}
	if !acquired {
		_ = handle.Close()
		return nil, errLockTimeout
	}
	return handle, nil
}

// lockFile acquires a blocking exclusive or shared lock using flock
// with bounded polling timeout and context cancellation.
func (dirs paths) lockFile(ctx context.Context, file string, exclusive bool, timeout time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	handle, err := dirs.openLockHandle(file)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		acquired, err := tryFlock(handle, exclusive)
		if err != nil {
			_ = handle.Close()
			return nil, err
		}
		if acquired {
			return func() { closeLock(handle) }, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			_ = handle.Close()
			return nil, errLockTimeout
		}
		wait := min(lockPollInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = handle.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
