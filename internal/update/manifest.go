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
	ManifestSchemaV1 = "agy-family-usage/manifest/v1"
	ManifestSchemaV2 = "agy-family-usage/manifest/v2"
	ManifestSchema   = ManifestSchemaV2

	// DefaultManifestV2MinVersion is the minimum release version that strictly
	// requires manifest/v2. Historical versions strictly below this threshold
	// remain readable under manifest/v1 during the transition period.
	DefaultManifestV2MinVersion = "0.4.23"

	maxManifestBytes = 32 << 10
	maxManifestFiles = 64
)

// ManifestV2MinVersion defines the cutoff version at and above which manifest/v1
// is rejected to prevent downgrade attacks. Setting it to "" temporarily disables
// the cutoff during open transition windows.
var ManifestV2MinVersion = DefaultManifestV2MinVersion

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

// ManifestSignMessageV1 builds the legacy 5-field Ed25519 signing payload for manifest/v1.
func ManifestSignMessageV1(client, version, binarySHA256, manifestHash string) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%s\n%s\n%s\n",
		ManifestSchemaV1, client, version, strings.ToLower(binarySHA256), strings.ToLower(manifestHash))
}

// ManifestSignMessage is kept for v1 compatibility; new callers should use
// ManifestSignMessageV2 which cryptographically binds platform.
func ManifestSignMessage(client, version, binarySHA256, manifestHash string) []byte {
	return ManifestSignMessageV1(client, version, binarySHA256, manifestHash)
}

// ManifestSignMessageV2 builds the 6-field Ed25519 signing payload for manifest/v2,
// cryptographically binding platform alongside schema, client, version, binary SHA-256,
// and manifestHash.
func ManifestSignMessageV2(client, version, platform, binarySHA256, manifestHash string) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%s\n%s\n%s\n%s\n",
		ManifestSchemaV2, client, version, platform, strings.ToLower(binarySHA256), strings.ToLower(manifestHash))
}

func normalizeManifestSchema(schema string) (string, bool) {
	switch strings.TrimSpace(schema) {
	case "", "v2", ManifestSchemaV2:
		return ManifestSchemaV2, true
	case "v1", ManifestSchemaV1:
		return ManifestSchemaV1, true
	default:
		return "", false
	}
}

func allowManifestV1(version, minV2Version string) bool {
	if _, valid := versionParts(version); !valid {
		return false
	}
	cutoff := strings.TrimSpace(minV2Version)
	if cutoff == "" {
		return true
	}
	return Newer(cutoff, version)
}

func SignManifest(dir, client, version string, key ed25519.PrivateKey) (Manifest, error) {
	return SignManifestFor(dir, client, version, PlatformID(), key)
}

func SignManifestFor(dir, client, version, platform string, key ed25519.PrivateKey) (Manifest, error) {
	return SignManifestForWithSchema(dir, client, version, platform, ManifestSchemaV2, key)
}

func SignManifestForWithSchema(dir, client, version, platform, schema string, key ed25519.PrivateKey) (Manifest, error) {
	normalizedSchema, ok := normalizeManifestSchema(schema)
	if !ok || client != "agy" || !validPlatformID(platform) || len(key) != ed25519.PrivateKeySize {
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
	var msg []byte
	if normalizedSchema == ManifestSchemaV2 {
		msg = ManifestSignMessageV2(client, version, platform, exe.SHA256, mh)
	} else {
		msg = ManifestSignMessageV1(client, version, exe.SHA256, mh)
	}
	sig := hex.EncodeToString(ed25519.Sign(key, msg))
	return Manifest{
		Schema:       normalizedSchema,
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
	if json.Unmarshal(raw, &m) != nil || m.Client != client || !validPlatformID(platform) || m.Platform != platform {
		return Manifest{}, []string{"manifest.json"}
	}
	if _, valid := versionParts(m.Version); !valid {
		return m, []string{"manifest.json"}
	}
	switch m.Schema {
	case ManifestSchemaV2:
	case ManifestSchemaV1:
		if !allowManifestV1(m.Version, ManifestV2MinVersion) {
			return m, []string{"manifest.json"}
		}
	default:
		return Manifest{}, []string{"manifest.json"}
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
	var msg []byte
	if m.Schema == ManifestSchemaV2 {
		msg = ManifestSignMessageV2(m.Client, m.Version, platform, exe.SHA256, declaredHash)
	} else {
		msg = ManifestSignMessageV1(m.Client, m.Version, exe.SHA256, declaredHash)
	}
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
