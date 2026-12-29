package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "init" {
		_, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(args[1]), 0700); err != nil {
			return err
		}
		file, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := file.WriteString(hex.EncodeToString(secret.Seed()) + "\n")
		return errors.Join(writeErr, file.Close())
	}
	if len(args) == 2 && args[0] == "public" {
		key, err := loadKey(args[1])
		if err == nil {
			_, err = os.Stdout.WriteString(hex.EncodeToString(key.Public().(ed25519.PublicKey)) + "\n")
		}
		return err
	}
	if len(args) >= 1 && args[0] == "manifest" {
		schema := familyupdate.ManifestSchemaV2
		pos := make([]string, 0, len(args)-1)
		for i := 1; i < len(args); i++ {
			arg := args[i]
			if arg == "--schema" {
				if i+1 >= len(args) {
					return errors.New("missing value for --schema")
				}
				i++
				schema = args[i]
				continue
			}
			if val, ok := strings.CutPrefix(arg, "--schema="); ok {
				schema = val
				continue
			}
			pos = append(pos, arg)
		}
		if len(pos) != 5 && len(pos) != 6 {
			return errors.New("usage: agy-release manifest [--schema v1|v2] <key-file> <client> <version> <plugin-dir> <manifest.json> [platform]")
		}
		key, err := loadKey(pos[0])
		if err != nil {
			return err
		}
		platform := familyupdate.DefaultPlatform
		if len(pos) == 6 {
			platform = pos[5]
		}
		manifest, err := familyupdate.SignManifestForWithSchema(pos[3], pos[1], pos[2], platform, schema, key)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(pos[4], append(raw, '\n'), 0644)
	}
	if len(args) >= 1 && args[0] == "gate" {
		return runReleaseGate(args[1:])
	}
	if (len(args) != 6 && len(args) != 7) || args[0] != "sign" {
		return errors.New("usage: agy-release init|public <key-file> | sign <key-file> <client> <version> <exe> <descriptor> [platform] | manifest [--schema v1|v2] <key-file> <client> <version> <plugin-dir> <manifest.json> [platform] | gate --version <ver> [--manifest-schema v1|v2] [--server-manifest-v2-ready] [--server-repo <magpie-plus-dir>]")
	}
	key, err := loadKey(args[1])
	if err != nil {
		return err
	}
	platform := familyupdate.DefaultPlatform
	if len(args) == 7 {
		platform = args[6]
	}
	binary, err := os.Open(args[4])
	if err != nil {
		return err
	}
	defer binary.Close()
	release, err := familyupdate.DescribeFor(platform, args[2], args[3], binary, key)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(release, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(args[5], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(append(raw, '\n'))
	return errors.Join(writeErr, file.Close())
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid family release key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func validReleaseVersion(value string) bool {
	fields := strings.Split(value, ".")
	if len(fields) != 3 {
		return false
	}
	for _, field := range fields {
		if len(field) == 0 || len(field) > 6 {
			return false
		}
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 || strconv.Itoa(n) != field {
			return false
		}
	}
	return true
}

func isTruthyEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func verifyServerManifestV2Source(repoDir string) error {
	integrityPath := filepath.Join(repoDir, "internal", "family", "integrity.go")
	raw, err := os.ReadFile(integrityPath)
	if err != nil {
		return fmt.Errorf("release gate blocked: cannot read server integrity file %s: %w", integrityPath, err)
	}
	src := string(raw)
	requiredTokens := []struct {
		token string
		desc  string
	}{
		{familyupdate.ManifestSchemaV2, "manifest/v2 domain separator"},
		{"manifestSignMessageV2", "manifestSignMessageV2 helper"},
		{familyupdate.DefaultManifestV2MinVersion, "0.4.23 manifest/v2 cutoff version"},
	}
	var missing []string
	for _, req := range requiredTokens {
		if !strings.Contains(src, req.token) {
			missing = append(missing, req.desc)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("release gate blocked: server %s lacks manifest/v2 verification support (missing: %s)",
			integrityPath, strings.Join(missing, ", "))
	}
	return nil
}

func runReleaseGate(args []string) error {
	var (
		version        string
		manifestSchema = "v2"
		serverReady    = isTruthyEnv("AGY_SERVER_MANIFEST_V2_READY")
		serverRepo     = strings.TrimSpace(os.Getenv("AGY_MAGPIE_SERVER_REPO"))
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--version":
			if i+1 >= len(args) {
				return errors.New("missing value for --version")
			}
			i++
			version = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--version="):
			version = strings.TrimSpace(strings.TrimPrefix(arg, "--version="))
		case arg == "--manifest-schema":
			if i+1 >= len(args) {
				return errors.New("missing value for --manifest-schema")
			}
			i++
			manifestSchema = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--manifest-schema="):
			manifestSchema = strings.TrimSpace(strings.TrimPrefix(arg, "--manifest-schema="))
		case arg == "--server-manifest-v2-ready":
			serverReady = true
		case arg == "--server-repo":
			if i+1 >= len(args) {
				return errors.New("missing value for --server-repo")
			}
			i++
			serverRepo = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--server-repo="):
			serverRepo = strings.TrimSpace(strings.TrimPrefix(arg, "--server-repo="))
		default:
			return fmt.Errorf("unknown gate argument: %s", arg)
		}
	}
	if !validReleaseVersion(version) {
		return fmt.Errorf("release gate: invalid --version %q", version)
	}
	var isV2 bool
	switch manifestSchema {
	case "", "v2", familyupdate.ManifestSchemaV2:
		isV2 = true
	case "v1", familyupdate.ManifestSchemaV1:
		isV2 = false
	default:
		return fmt.Errorf("release gate blocked: invalid --manifest-schema=%q (expected v1 or v2)", manifestSchema)
	}
	isBelowV2Cutoff := familyupdate.Newer(familyupdate.DefaultManifestV2MinVersion, version)
	if !isV2 {
		// Only versions strictly below DefaultManifestV2MinVersion (0.4.23) with
		// explicit manifest/v1 schema are exempt from the server v2 readiness gate.
		if isBelowV2Cutoff {
			return nil
		}
		return fmt.Errorf("release gate blocked: version %s (>= %s) must be signed with manifest/v2, got --manifest-schema=%q",
			version, familyupdate.DefaultManifestV2MinVersion, manifestSchema)
	}
	if serverRepo != "" {
		return verifyServerManifestV2Source(serverRepo)
	}
	if serverReady {
		return nil
	}
	return fmt.Errorf("release gate blocked: version %s with manifest/v2 requires magpie-plus server manifest/v2 verification support before publishing; pass --server-repo <magpie-plus-dir> (or AGY_MAGPIE_SERVER_REPO) to verify server source, or --server-manifest-v2-ready (or AGY_SERVER_MANIFEST_V2_READY=1) after confirming the server upgrade is live",
		version)
}
