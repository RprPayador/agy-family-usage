package familyupdate

import (
	"slices"
	"strings"
	"testing"
)

func TestSanitizedChildEnvDeduplicatesPluginRoot(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"AGY_USAGE_PLUGIN_ROOT=/fake/dir1",
		"agy_usage_plugin_root=/fake/dir2",
		"Agy_Usage_Plugin_Root=/fake/dir3",
		"HOME=/Users/tester",
	}

	// Windows: case-insensitive filtering removes all casing variants and sets only the real root.
	winEnv := sanitizedChildEnv(base, `C:\real\plugin`, true)
	var winMatches []string
	for _, entry := range winEnv {
		k, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(k, pluginRootEnvKey) {
			winMatches = append(winMatches, entry)
		}
	}
	if len(winMatches) != 1 || winMatches[0] != `AGY_USAGE_PLUGIN_ROOT=C:\real\plugin` {
		t.Fatalf("windows sanitized env mismatch: matches=%v full=%v", winMatches, winEnv)
	}
	if !slices.Contains(winEnv, "PATH=/usr/bin") || !slices.Contains(winEnv, "HOME=/Users/tester") {
		t.Fatalf("windows sanitized env dropped unrelated vars: %v", winEnv)
	}

	// Unix: exact-key filtering removes AGY_USAGE_PLUGIN_ROOT and replaces it with the real root.
	unixEnv := sanitizedChildEnv([]string{
		"PATH=/usr/bin",
		"AGY_USAGE_PLUGIN_ROOT=/fake/dir",
		"AGY_USAGE_PLUGIN_ROOT=/fake/dir-dup",
		"HOME=/Users/tester",
	}, "/real/plugin", false)
	var unixMatches []string
	for _, entry := range unixEnv {
		k, _, _ := strings.Cut(entry, "=")
		if k == pluginRootEnvKey {
			unixMatches = append(unixMatches, entry)
		}
	}
	if len(unixMatches) != 1 || unixMatches[0] != "AGY_USAGE_PLUGIN_ROOT=/real/plugin" {
		t.Fatalf("unix sanitized env mismatch: matches=%v full=%v", unixMatches, unixEnv)
	}
}

func TestPluginRootFromExeIgnoresEnv(t *testing.T) {
	t.Setenv("AGY_USAGE_PLUGIN_ROOT", "/fake/decoy/dir")
	got := pluginRootFromExe()
	if got == "" || got == "/fake/decoy/dir" {
		t.Fatalf("pluginRootFromExe must ignore external AGY_USAGE_PLUGIN_ROOT, got %q", got)
	}
}
