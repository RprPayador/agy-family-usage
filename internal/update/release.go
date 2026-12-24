package familyupdate

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const Limit = 64 << 20

var errRelease = errors.New("invalid family plugin release")

type Release struct {
	Client    string `json:"client"`
	Version   string `json:"version"`
	Platform  string `json:"platform,omitempty"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

func (release Release) effectivePlatform() string {
	if release.Platform == "" {
		return DefaultPlatform
	}
	return release.Platform
}

func versionParts(value string) (parts [3]int, valid bool) {
	fields := strings.Split(value, ".")
	if len(fields) != len(parts) {
		return parts, false
	}
	for index, field := range fields {
		if len(field) == 0 || len(field) > 6 {
			return parts, false
		}
		number, err := strconv.Atoi(field)
		if err != nil || number < 0 || strconv.Itoa(number) != field {
			return parts, false
		}
		parts[index] = number
	}
	return parts, true
}

func Newer(candidate, installed string) bool {
	left, valid := versionParts(candidate)
	right, known := versionParts(installed)
	if !valid || !known {
		return false
	}
	for index, number := range left {
		if lower := cmp.Compare(number, right[index]); lower != 0 {
			return lower > 0
		}
	}
	return false
}

func (release Release) message() ([]byte, error) {
	_, valid := versionParts(release.Version)
	platform := release.effectivePlatform()
	digest, err := hex.DecodeString(release.SHA256)
	if !valid || !validPlatformID(platform) || release.Client != "agy" && release.Client != "magpie" ||
		release.Size <= 0 || release.Size > Limit || err != nil || len(digest) != sha256.Size {
		return nil, errRelease
	}
	return fmt.Appendf(nil, "magpie-family-plugin/%s/v1\n%s\n%s\n%d\n%s\n",
		platform, release.Client, release.Version, release.Size, release.SHA256), nil
}

func (release Release) Trusted(client, version, encodedKey string) bool {
	return release.TrustedFor(PlatformID(), client, version, encodedKey)
}

func (release Release) TrustedFor(platform, client, version, encodedKey string) bool {
	if release.Client != client || release.effectivePlatform() != platform || !Newer(release.Version, version) {
		return false
	}
	message, err := release.message()
	key, keyErr := hex.DecodeString(encodedKey)
	signature, sigErr := hex.DecodeString(release.Signature)
	return err == nil && keyErr == nil && len(key) == ed25519.PublicKeySize && sigErr == nil &&
		ed25519.Verify(ed25519.PublicKey(key), message, signature)
}

func (release Release) matches(data io.Reader) bool {
	hasher := sha256.New()
	size, err := io.Copy(hasher, io.LimitReader(data, release.Size+1))
	return err == nil && size == release.Size && hex.EncodeToString(hasher.Sum(nil)) == release.SHA256
}

func Describe(client, version string, binary io.Reader, key ed25519.PrivateKey) (Release, error) {
	return DescribeFor(PlatformID(), client, version, binary, key)
}

func DescribeFor(platform, client, version string, binary io.Reader, key ed25519.PrivateKey) (Release, error) {
	if !validPlatformID(platform) {
		return Release{}, errRelease
	}
	hasher := sha256.New()
	size, err := io.Copy(hasher, io.LimitReader(binary, Limit+1))
	release := Release{Client: client, Version: version, Size: size, SHA256: hex.EncodeToString(hasher.Sum(nil))}
	if platform != DefaultPlatform {
		release.Platform = platform
	}
	message, messageErr := release.message()
	if err != nil || messageErr != nil || len(key) != ed25519.PrivateKeySize {
		return Release{}, errRelease
	}
	release.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	return release, nil
}

func writeBeside(folder, name string, data []byte) error {
	return writeBesideMode(folder, name, data, 0600)
}

func writeBesideMode(folder, name string, data []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(folder, ".plugin-release-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), filepath.Join(folder, name))
}
