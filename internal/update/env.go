package familyupdate

import (
	"os"
	"path/filepath"
	"strings"
)

const pluginRootEnvKey = "AGY_USAGE_PLUGIN_ROOT"

func pluginRootFromExe() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(filepath.Clean(exe))
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolvedDir
	}
	return filepath.Clean(dir)
}

func sanitizedChildEnv(base []string, pluginRoot string, caseInsensitive bool) []string {
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		key, _, hasEq := strings.Cut(entry, "=")
		if hasEq {
			if caseInsensitive {
				if strings.EqualFold(key, pluginRootEnvKey) {
					continue
				}
			} else if key == pluginRootEnvKey {
				continue
			}
		}
		out = append(out, entry)
	}
	if pluginRoot != "" {
		out = append(out, pluginRootEnvKey+"="+pluginRoot)
	}
	return out
}
