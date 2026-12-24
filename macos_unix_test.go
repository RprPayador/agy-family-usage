//go:build darwin || linux

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestUnixLayoutSaveLoadAndFlock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGY_FAMILY_USAGE_DATA", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")

	dirs, err := layout()
	if err != nil {
		t.Fatalf("layout failed: %v", err)
	}
	if runtime.GOOS == "darwin" {
		wantSupport := filepath.Join(home, "Library", "Application Support")
		if dirs.roaming != wantSupport || dirs.local != wantSupport {
			t.Fatalf("darwin roaming/local = (%q, %q), want %q", dirs.roaming, dirs.local, wantSupport)
		}
	}

	type payload struct {
		Value string `json:"value"`
	}
	if err := dirs.save("test.dat", payload{Value: "ok"}); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(dirs.data, "test.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("saved file mode = %o, want 0600", info.Mode().Perm())
	}
	var got payload
	if err := dirs.load("test.dat", &got); err != nil || got.Value != "ok" {
		t.Fatalf("load failed: %+v, err=%v", got, err)
	}

	lock1, err := dirs.lockNamed("sync.lock")
	if err != nil {
		t.Fatalf("first flock failed: %v", err)
	}
	if lock2, err := dirs.lockNamed("sync.lock"); err == nil {
		closeLock(lock2)
		closeLock(lock1)
		t.Fatal("expected second flock to fail while first lock is held")
	}
	closeLock(lock1)
	lock3, err := dirs.lockNamed("sync.lock")
	if err != nil {
		t.Fatalf("flock after release failed: %v", err)
	}
	closeLock(lock3)
}

func TestUnixAgyProcessMatchingAndCandidates(t *testing.T) {
	for _, wantTrue := range []string{
		"/opt/homebrew/bin/agy acp",
		"/usr/local/bin/agy usage --output-format json",
		"agy",
		"/Applications/Antigravity.app/Contents/MacOS/Antigravity --lang=zh-CN",
		"/Applications/Antigravity.app/Contents/MacOS/Electron",
		"/Users/tester/Applications/Antigravity - Insiders.app/Contents/MacOS/Antigravity",
	} {
		if !matchUnixAgyProcess(wantTrue) {
			t.Errorf("expected matchUnixAgyProcess(%q) == true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"/Users/tester/.gemini/config/plugins/agy-usage/agy-usage watch",
		"./agy-usage mcp",
		"/Users/tester/Library/Application Support/agy-family-usage/plugin-updates/agy-0.4.16-0123456789abcdef watch",
		"/usr/bin/python3 script.py",
	} {
		if matchUnixAgyProcess(wantFalse) {
			t.Errorf("expected matchUnixAgyProcess(%q) == false", wantFalse)
		}
	}
	if runtime.GOOS == "darwin" {
		cands := agyExeCandidates(paths{home: "/Users/tester"})
		for _, must := range []string{
			"/Users/tester/.local/bin/agy",
			"/opt/homebrew/bin/agy",
			"/usr/local/bin/agy",
			"/Applications/Antigravity.app/Contents/MacOS/agy",
			"/Applications/Antigravity.app/Contents/Resources/app/bin/agy",
		} {
			if !slices.Contains(cands, must) {
				t.Errorf("missing macOS agy candidate %q in %v", must, cands)
			}
		}
	}
}
