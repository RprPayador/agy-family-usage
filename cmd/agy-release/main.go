package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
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
	if (len(args) != 6 && len(args) != 7) || args[0] != "sign" {
		return errors.New("usage: agy-release init|public <key-file> | sign <key-file> <client> <version> <exe> <descriptor> [platform] | manifest [--schema v1|v2] <key-file> <client> <version> <plugin-dir> <manifest.json> [platform]")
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
