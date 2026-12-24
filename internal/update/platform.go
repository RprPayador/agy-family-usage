package familyupdate

import (
	"runtime"
	"strings"
)

const (
	DefaultPlatform = "windows-amd64"
)

// PlatformID returns the canonical GOOS-GOARCH platform identifier.
func PlatformID() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

// BinaryNameForPlatform returns the executable filename for the given platform.
func BinaryNameForPlatform(platform string) string {
	if platform == "" || strings.HasPrefix(platform, "windows-") {
		return "agy-usage.exe"
	}
	return "agy-usage"
}

// BinaryName returns the executable filename for the current runtime platform.
func BinaryName() string {
	return BinaryNameForPlatform(PlatformID())
}

// ReleaseExtForPlatform returns the filename suffix for staged/release binaries.
func ReleaseExtForPlatform(platform string) string {
	if platform == "" || strings.HasPrefix(platform, "windows-") {
		return ".exe"
	}
	return ""
}

// RequiredFilesForPlatform returns every runtime file bound into manifest.json
// for the given platform.
func RequiredFilesForPlatform(platform string) []string {
	return []string{
		BinaryNameForPlatform(platform),
		"hooks.json",
		"mcp_config.json",
		"plugin.json",
	}
}

func validPlatformID(platform string) bool {
	if platform == "" || len(platform) > 32 {
		return false
	}
	osName, arch, ok := strings.Cut(platform, "-")
	if !ok || osName == "" || arch == "" || strings.Contains(arch, "-") {
		return false
	}
	for _, r := range platform {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return false
		}
	}
	return true
}
