package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func spawnWatch() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "watch")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}

func (dirs paths) findAgyExe() string {
	isRegular := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular()
	}
	if dirs.local != "" {
		if exe := filepath.Join(dirs.local, "agy", "bin", "agy.exe"); isRegular(exe) {
			return exe
		}
	}
	if found, err := exec.LookPath("agy.exe"); err == nil && isRegular(found) {
		return found
	}
	if dirs.home != "" {
		if exe := filepath.Join(dirs.home, ".local", "bin", "agy.exe"); isRegular(exe) {
			return exe
		}
		if exe := filepath.Join(dirs.home, ".gemini", "bin", "agy.exe"); isRegular(exe) {
			return exe
		}
	}
	return ""
}

func (dirs paths) runUsageWithErr(ctx context.Context) ([]byte, error) {
	exe := dirs.findAgyExe()
	if exe == "" {
		return nil, quotaNoExe
	}
	if os.MkdirAll(dirs.data, 0700) != nil {
		return nil, quotaExecErr
	}
	run, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(run, exe, "usage", "--output-format", "json")
	cmd.Dir = dirs.data
	cmd.Env = usageEnv(os.Environ())
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var output bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &output, limit: 1 << 20}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(run.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, quotaTimeout
		}
		return nil, quotaExecErr
	}
	return output.Bytes(), nil
}
