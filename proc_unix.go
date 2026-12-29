//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func spawnWatch() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "watch")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}

func agyExeCandidates(dirs paths) []string {
	var list []string
	if dirs.home != "" {
		list = append(list,
			filepath.Join(dirs.home, ".local", "bin", "agy"),
			filepath.Join(dirs.home, ".gemini", "bin", "agy"),
		)
	}
	if runtime.GOOS == "darwin" {
		list = append(list,
			"/opt/homebrew/bin/agy",
			"/usr/local/bin/agy",
			"/Applications/Antigravity.app/Contents/MacOS/agy",
			"/Applications/Antigravity.app/Contents/Resources/app/bin/agy",
			"/Applications/Antigravity - Insiders.app/Contents/MacOS/agy",
			"/Applications/Antigravity - Insiders.app/Contents/Resources/app/bin/agy",
		)
		if dirs.home != "" {
			list = append(list,
				filepath.Join(dirs.home, "Applications", "Antigravity.app", "Contents", "MacOS", "agy"),
				filepath.Join(dirs.home, "Applications", "Antigravity.app", "Contents", "Resources", "app", "bin", "agy"),
				filepath.Join(dirs.home, "Applications", "Antigravity - Insiders.app", "Contents", "MacOS", "agy"),
				filepath.Join(dirs.home, "Applications", "Antigravity - Insiders.app", "Contents", "Resources", "app", "bin", "agy"),
			)
		}
	}
	return list
}

func (dirs paths) findAgyExe() string {
	isExecutable := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0
	}
	if dirs.home != "" {
		if exe := filepath.Join(dirs.home, ".local", "bin", "agy"); isExecutable(exe) {
			return exe
		}
	}
	if found, err := exec.LookPath("agy"); err == nil && isExecutable(found) {
		return found
	}
	for _, candidate := range agyExeCandidates(dirs) {
		if isExecutable(candidate) {
			return candidate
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
