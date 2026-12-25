package familyupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	ManifestSchema   = "agy-family-usage/manifest/v1"
	maxManifestBytes = 32 << 10
	maxManifestFiles = 64
)

// fileDigest is indirected for unit tests to verify that disk hashing is never
// triggered before Ed25519 signature verification succeeds.
var fileDigest = FileDigest

// RequiredManifestFiles lists every runtime file in the plugin directory whose
// integrity is cryptographically bound into manifest.json.
var RequiredManifestFiles = []string{
	"agy-usage.exe",
	"hooks.json",
	"mcp_config.json",
	"plugin.json",
}

type ManifestFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Schema       string                  `json:"schema"`
	Client       string                  `json:"client"`
	Version      string                  `json:"version"`
	Platform     string                  `json:"platform"`
	Files        map[string]ManifestFile `json:"files"`
	ManifestHash string                  `json:"manifestHash"`
	Signature    string                  `json:"signature"`
}

// validManifestFileName allows only clean, sibling filenames inside the plugin
// directory and rejects traversal segments, path separators, and absolute paths.
func validManifestFileName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00:") || filepath.IsAbs(name) {
		return false
	}
	return filepath.Base(name) == name && filepath.Clean(name) == name
}

func readRegularLimited(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("missing or oversized regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("file unreadable or oversized")
	}
	return data, nil
}

func FileDigest(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, errors.New("missing regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hasher := sha256.New()
	size, err := io.Copy(hasher, io.LimitReader(file, Limit+1))
	if err != nil || size > Limit {
		return "", 0, errors.New("file unreadable or oversized")
	}
	return hex.EncodeToString(hasher.Sum(nil)), size, nil
}

// ComputeManifestHash hashes the canonical sorted file table:
// "<name>:<size>:<sha256>\n" for every entry in files.
func ComputeManifestHash(files map[string]ManifestFile) (string, error) {
	if len(files) == 0 || len(files) > maxManifestFiles {
		return "", errRelease
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if !validManifestFileName(name) {
			return "", errRelease
		}
		names = append(names, name)
	}
	slices.Sort(names)
	hasher := sha256.New()
	for _, name := range names {
		entry := files[name]
		if entry.Size <= 0 || entry.Size > Limit || len(entry.SHA256) != 64 {
			return "", errRelease
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			return "", errRelease
		}
		_, _ = fmt.Fprintf(hasher, "%s:%d:%s\n", name, entry.Size, strings.ToLower(entry.SHA256))
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func ManifestSignMessage(client, version, binarySHA256, manifestHash string) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%s\n%s\n%s\n",
		ManifestSchema, client, version, strings.ToLower(binarySHA256), strings.ToLower(manifestHash))
}

func SignManifest(dir, client, version string, key ed25519.PrivateKey) (Manifest, error) {
	return SignManifestFor(dir, client, version, PlatformID(), key)
}

func SignManifestFor(dir, client, version, platform string, key ed25519.PrivateKey) (Manifest, error) {
	if client != "agy" || !validPlatformID(platform) || len(key) != ed25519.PrivateKeySize {
		return Manifest{}, errRelease
	}
	if _, valid := versionParts(version); !valid {
		return Manifest{}, errRelease
	}
	required := RequiredFilesForPlatform(platform)
	exeName := BinaryNameForPlatform(platform)
	files := make(map[string]ManifestFile, len(required))
	for _, name := range required {
		sum, size, err := FileDigest(filepath.Join(dir, name))
		if err != nil {
			return Manifest{}, fmt.Errorf("hash %s: %w", name, err)
		}
		files[name] = ManifestFile{SHA256: sum, Size: size}
	}
	mh, err := ComputeManifestHash(files)
	if err != nil {
		return Manifest{}, err
	}
	exe := files[exeName]
	msg := ManifestSignMessage(client, version, exe.SHA256, mh)
	sig := hex.EncodeToString(ed25519.Sign(key, msg))
	return Manifest{
		Schema:       ManifestSchema,
		Client:       client,
		Version:      version,
		Platform:     platform,
		Files:        files,
		ManifestHash: mh,
		Signature:    sig,
	}, nil
}

func VerifyManifest(dir, client, encodedPublicKey string) (Manifest, []string) {
	return VerifyManifestFor(dir, client, PlatformID(), encodedPublicKey)
}

func VerifyManifestFor(dir, client, platform, encodedPublicKey string) (Manifest, []string) {
	raw, err := readRegularLimited(filepath.Join(dir, "manifest.json"), maxManifestBytes)
	if err != nil {
		return Manifest{}, []string{"manifest.json"}
	}
	var m Manifest
	if json.Unmarshal(raw, &m) != nil || m.Schema != ManifestSchema || m.Client != client || !validPlatformID(platform) || m.Platform != platform {
		return Manifest{}, []string{"manifest.json"}
	}
	if _, valid := versionParts(m.Version); !valid {
		return m, []string{"manifest.json"}
	}
	pub, err := hex.DecodeString(strings.TrimSpace(encodedPublicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return m, []string{"public-key"}
	}
	sig, err := hex.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return m, []string{"manifest.json"}
	}
	if len(m.Files) == 0 || len(m.Files) > maxManifestFiles {
		return m, []string{"manifest.json"}
	}
	for name := range m.Files {
		if !validManifestFileName(name) {
			return m, []string{"manifest.json"}
		}
	}
	required := RequiredFilesForPlatform(platform)
	exeName := BinaryNameForPlatform(platform)
	var issues []string
	for _, reqName := range required {
		if _, ok := m.Files[reqName]; !ok {
			issues = append(issues, reqName)
		}
	}
	if len(issues) > 0 {
		return m, issues
	}
	// Verify manifest hash and Ed25519 signature BEFORE hashing any files on disk.
	declaredHash, err := ComputeManifestHash(m.Files)
	if err != nil || !strings.EqualFold(declaredHash, m.ManifestHash) {
		return m, []string{"manifest.json"}
	}
	exe := m.Files[exeName]
	msg := ManifestSignMessage(m.Client, m.Version, exe.SHA256, declaredHash)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return m, []string{"manifest.signature"}
	}
	names := make([]string, 0, len(m.Files))
	for name := range m.Files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		expected := m.Files[name]
		sum, size, err := fileDigest(filepath.Join(dir, name))
		if err != nil || size != expected.Size || !strings.EqualFold(sum, expected.SHA256) {
			issues = append(issues, name)
			continue
		}
	}
	if len(issues) > 0 {
		return m, issues
	}
	return m, nil
}
