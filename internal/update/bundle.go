package familyupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxBundleFileBytes = 256 << 10
	maxBundleTotalSize = Limit + (1 << 20)
)

var (
	errBundleRejected = errors.New("invalid or untrusted family plugin bundle")
	errRootUnwritable = errors.New("plugin root directory is not writable")
)

func allowedBundleEntry(name, exeName string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return false
	}
	if name == exeName {
		return true
	}
	switch name {
	case "hooks.json", "mcp_config.json", "plugin.json", "manifest.json", "README.md", "LICENSE":
		return true
	default:
		return false
	}
}

func extractValidatedBundle(zipData []byte, stageDir, exeName string) (exeBytes []byte, present []string, err error) {
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, nil, errBundleRejected
	}
	seen := map[string]bool{}
	var total int64
	for _, f := range zr.File {
		name := f.Name
		if !allowedBundleEntry(name, exeName) || seen[name] {
			return nil, nil, errBundleRejected
		}
		mode := f.Mode()
		if mode.Type() != 0 {
			// Reject directories, symlinks, FIFOs, devices.
			return nil, nil, errBundleRejected
		}
		maxEntry := int64(maxBundleFileBytes)
		if name == exeName {
			maxEntry = Limit
		}
		if f.UncompressedSize64 > uint64(maxEntry) {
			return nil, nil, errBundleRejected
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, errBundleRejected
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxEntry+1))
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) > maxEntry {
			return nil, nil, errBundleRejected
		}
		total += int64(len(data))
		if total > maxBundleTotalSize {
			return nil, nil, errBundleRejected
		}
		fileMode := os.FileMode(0644)
		if name == exeName {
			fileMode = 0755
			exeBytes = data
		}
		if err := os.WriteFile(filepath.Join(stageDir, name), data, fileMode); err != nil {
			return nil, nil, err
		}
		seen[name] = true
		present = append(present, name)
	}
	if len(exeBytes) == 0 || !seen["manifest.json"] || !seen["plugin.json"] || !seen["hooks.json"] || !seen["mcp_config.json"] {
		return nil, nil, errBundleRejected
	}
	return exeBytes, present, nil
}

func cleanupOldBinaries(pluginRoot, exeName string) {
	entries, err := os.ReadDir(pluginRoot)
	if err != nil {
		return
	}
	prefix := exeName + ".old."
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		// Best-effort removal: locked executables currently running remain untouched.
		_ = os.Remove(filepath.Join(pluginRoot, entry.Name()))
	}
}

func sameFilePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// InstallBundle verifies a signed release zip archive against the baked-in Ed25519
// release public key and atomically updates pluginRoot (renaming any running Windows
// executable aside to <exe>.old.<ts> so live MCP/watch processes keep executing).
// It also stages the verified executable and per-version descriptor under plugin-updates/.
// Returns errRootUnwritable if pluginRoot cannot be updated in place (caller may fall
// back to staged Engine.Install). Returns errBundleRejected for any signature, hash,
// manifest, zip structure, or probe mismatch.
func (engine Engine) InstallBundle(ctx context.Context, pluginRoot string, release Release, zipData []byte) error {
	platform := PlatformID()
	if !release.TrustedFor(platform, engine.Client, engine.Version, engine.Key) {
		return errBundleRejected
	}
	if pluginRoot == "" || sameFilePath(pluginRoot, engine.folder()) {
		return errRootUnwritable
	}
	if info, err := os.Stat(filepath.Join(pluginRoot, "plugin.json")); err != nil || !info.Mode().IsRegular() {
		return errRootUnwritable
	}
	exeName := BinaryNameForPlatform(platform)
	stageDir, err := os.MkdirTemp(pluginRoot, ".agy-stage-*")
	if err != nil {
		return fmt.Errorf("%w: %v", errRootUnwritable, err)
	}
	defer os.RemoveAll(stageDir)

	exeBytes, present, err := extractValidatedBundle(zipData, stageDir, exeName)
	if err != nil {
		return err
	}
	manifest, issues := VerifyManifestFor(stageDir, engine.Client, platform, engine.Key)
	if len(issues) > 0 {
		return errBundleRejected
	}
	exeEntry, ok := manifest.Files[exeName]
	if !ok || manifest.Version != release.Version || exeEntry.Size != release.Size || !strings.EqualFold(exeEntry.SHA256, release.SHA256) {
		return errBundleRejected
	}
	var pj struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	pjRaw, err := os.ReadFile(filepath.Join(stageDir, "plugin.json"))
	if err != nil || json.Unmarshal(pjRaw, &pj) != nil || pj.Version != release.Version || pj.Name == "" {
		return errBundleRejected
	}
	if !release.matches(bytes.NewReader(exeBytes)) {
		return errBundleRejected
	}

	stagedExe := filepath.Join(stageDir, exeName)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(stagedExe, 0755); err != nil {
			return err
		}
		if runtime.GOOS == "darwin" {
			_ = exec.CommandContext(ctx, "xattr", "-d", "com.apple.quarantine", stagedExe).Run()
		}
	}
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probe, stagedExe, "--update-version")
	cmd.Dir = stageDir
	hideBundleWindow(cmd)
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != release.Version {
		return errBundleRejected
	}

	// Stage into plugin-updates/ first (keeps per-version descriptor and pointer in sync).
	if err := engine.Install(ctx, release, exeBytes); err != nil {
		return err
	}

	// Atomically swap pluginRoot:
	// 1. On Windows (and safely on Unix), rename existing exe to <exe>.old.<ts>
	//    so running processes keep executing from their open handle.
	// 2. Move new exe into place, rolling back immediately if rename fails.
	// 3. Replace hooks.json, mcp_config.json, plugin.json, manifest.json, and
	//    optional README.md/LICENSE, rolling back all touched files on failure.
	ts := time.Now().UTC().Format("20060102150405.000")
	targetExe := filepath.Join(pluginRoot, exeName)
	backupExe := filepath.Join(pluginRoot, exeName+".old."+ts)
	hadExe := false
	if _, statErr := os.Lstat(targetExe); statErr == nil {
		if err := renameWithRetry(targetExe, backupExe); err != nil {
			return fmt.Errorf("%w: rename exe: %w", errRootUnwritable, err)
		}
		hadExe = true
	}
	if err := renameWithRetry(stagedExe, targetExe); err != nil {
		var rbErr error
		if hadExe {
			if restoreErr := renameWithRetry(backupExe, targetExe); restoreErr != nil {
				rbErr = fmt.Errorf("restore exe: %w", restoreErr)
			}
		}
		if rbErr != nil {
			return fmt.Errorf("%w: install exe: %w (rollback failed: %w)", errRootUnwritable, err, rbErr)
		}
		return fmt.Errorf("%w: install exe: %w", errRootUnwritable, err)
	}

	type fileBackup struct {
		path    string
		data    []byte
		mode    os.FileMode
		existed bool
	}
	var backups []fileBackup
	rollback := func() error {
		var errs []error
		for i := len(backups) - 1; i >= 0; i-- {
			b := backups[i]
			if b.existed {
				if err := writeBesideMode(filepath.Dir(b.path), filepath.Base(b.path), b.data, b.mode); err != nil {
					errs = append(errs, fmt.Errorf("restore %s: %w", filepath.Base(b.path), err))
				}
			} else {
				if err := os.Remove(b.path); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove %s: %w", filepath.Base(b.path), err))
				}
			}
		}
		if hadExe {
			failedExe := targetExe + ".rollback." + ts
			if err := renameWithRetry(targetExe, failedExe); err != nil {
				errs = append(errs, fmt.Errorf("move failed exe: %w", err))
			}
			if err := renameWithRetry(backupExe, targetExe); err != nil {
				errs = append(errs, fmt.Errorf("restore exe: %w", err))
			}
			_ = os.Remove(failedExe)
		}
		return errors.Join(errs...)
	}

	swapOrder := []string{"hooks.json", "mcp_config.json", "plugin.json", "manifest.json", "README.md", "LICENSE"}
	presentSet := make(map[string]bool, len(present))
	for _, n := range present {
		presentSet[n] = true
	}
	for _, name := range swapOrder {
		if !presentSet[name] {
			continue
		}
		dst := filepath.Join(pluginRoot, name)
		var b fileBackup
		b.path = dst
		if info, statErr := os.Lstat(dst); statErr == nil && info.Mode().IsRegular() {
			orig, readErr := os.ReadFile(dst)
			if readErr != nil {
				if rbErr := rollback(); rbErr != nil {
					return fmt.Errorf("%w: backup %s: %w (rollback failed: %w)", errRootUnwritable, name, readErr, rbErr)
				}
				return fmt.Errorf("%w: backup %s: %w", errRootUnwritable, name, readErr)
			}
			b.data = orig
			b.mode = info.Mode().Perm()
			b.existed = true
		}
		if err := renameWithRetry(filepath.Join(stageDir, name), dst); err != nil {
			if rbErr := rollback(); rbErr != nil {
				return fmt.Errorf("%w: install %s: %w (rollback failed: %w)", errRootUnwritable, name, err, rbErr)
			}
			return fmt.Errorf("%w: install %s: %w", errRootUnwritable, name, err)
		}
		backups = append(backups, b)
	}

	cleanupOldBinaries(pluginRoot, exeName)
	return nil
}

// IsRootUnwritable reports whether InstallBundle failed only because pluginRoot
// could not be modified in place (as opposed to a cryptographic/validation rejection).
func IsRootUnwritable(err error) bool {
	return errors.Is(err, errRootUnwritable)
}
