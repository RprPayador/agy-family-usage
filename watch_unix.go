//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func writeWatchPID(handle lockHandle, text string) {
	if handle == nil || len(text) == 0 {
		return
	}
	_ = handle.Truncate(0)
	_, _ = handle.Seek(0, 0)
	_, _ = handle.WriteString(text)
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func matchUnixAgyProcess(args string) bool {
	trimmed := strings.TrimSpace(args)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "agy-usage") || strings.Contains(lower, "/plugin-updates/agy-") {
		return false
	}
	if strings.Contains(trimmed, "/Antigravity.app/Contents/MacOS/") ||
		strings.Contains(trimmed, "/Antigravity - Insiders.app/Contents/MacOS/") {
		return true
	}
	exe := trimmed
	if idx := strings.IndexAny(trimmed, " \t"); idx >= 0 {
		exe = trimmed[:idx]
	}
	base := strings.ToLower(filepath.Base(exe))
	return base == "agy" || base == "antigravity"
}

func agyRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ps", "-ax", "-o", "uid=,args=")
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &out, limit: 2 << 20}
	if err := cmd.Run(); err != nil {
		return false
	}
	ownUID := strconv.Itoa(os.Getuid())
	for line := range bytes.Lines(out.Bytes()) {
		fields := strings.TrimSpace(string(line))
		if fields == "" {
			continue
		}
		sep := strings.IndexAny(fields, " \t")
		if sep <= 0 {
			continue
		}
		if fields[:sep] != ownUID {
			continue
		}
		if matchUnixAgyProcess(fields[sep+1:]) {
			return true
		}
	}
	return false
}
