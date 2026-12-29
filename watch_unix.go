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

func isUnixAgyExeName(name string) bool {
	switch name {
	case "agy", "antigravity", "orca", "orcad", "acp-server":
		return true
	default:
		return false
	}
}

// looksLikeSingleUnixPathPrefix reports whether prefix before "/<exe>" can be a
// single absolute executable directory path (possibly containing spaces) rather
// than a separate command followed by path or flag arguments.
func looksLikeSingleUnixPathPrefix(prefix string) bool {
	for i := 0; i < len(prefix); i++ {
		if prefix[i] != ' ' && prefix[i] != '\t' {
			continue
		}
		rest := prefix[i+1:]
		if rest == "" {
			return false
		}
		if rest[0] == '/' {
			return false
		}
		if rest[0] == '-' && (len(rest) == 1 || (rest[1] != ' ' && rest[1] != '\t')) {
			return false
		}
		if rest == "." || rest == ".." || strings.HasPrefix(rest, "./") || strings.HasPrefix(rest, "../") {
			return false
		}
	}
	return true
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
		strings.Contains(trimmed, "/Antigravity - Insiders.app/Contents/MacOS/") ||
		strings.Contains(trimmed, "/Orca.app/Contents/MacOS/") {
		return true
	}
	exe := lower
	if idx := strings.IndexAny(lower, " \t"); idx >= 0 {
		exe = lower[:idx]
	}
	if isUnixAgyExeName(filepath.Base(exe)) {
		return true
	}
	if strings.HasPrefix(lower, "/") {
		for _, name := range []string{"agy", "antigravity", "orca", "orcad", "acp-server"} {
			needle := "/" + name
			for offset := 0; offset < len(lower); {
				rel := strings.Index(lower[offset:], needle)
				if rel < 0 {
					break
				}
				pos := offset + rel
				end := pos + len(needle)
				if (end == len(lower) || lower[end] == ' ' || lower[end] == '\t') &&
					looksLikeSingleUnixPathPrefix(lower[:pos]) {
					return true
				}
				offset = pos + 1
			}
		}
	}
	return false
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
