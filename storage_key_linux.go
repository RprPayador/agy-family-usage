//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	linuxKeystoreEnv       = "AGY_FAMILY_USAGE_KEYSTORE"
	linuxKeystoreAuto      = "auto"
	linuxKeystoreSecretSvc = "secret-service"
	linuxKeystoreMachine   = "machine"
	linuxMachineSaltFile   = ".master.salt"
	linuxMachineSaltLen    = 32
	linuxMachineKDFDomain  = "agy-family-usage-machine-key-v1"
)

// Overridable in tests.
var (
	linuxSecretToolLookPath = func() (string, error) { return exec.LookPath("secret-tool") }
	linuxSecretToolRunner   = runLinuxSecretTool
	linuxMachineIDPaths     = []string{"/etc/machine-id", "/var/lib/dbus/machine-id"}
)

func runLinuxSecretTool(ctx context.Context, bin string, stdin []byte, args ...string) (stdout, stderr []byte, exitCode int, err error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &limitedWriter{buffer: &outBuf, limit: 8 << 10}
	cmd.Stderr = &limitedWriter{buffer: &errBuf, limit: 8 << 10}
	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return outBuf.Bytes(), errBuf.Bytes(), exitCode, err
}

type linuxKeyStore struct{}

func newPlatformKeyStore() storageKeyStore {
	return linuxKeyStore{}
}

func linuxKeystoreMode() (string, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(linuxKeystoreEnv)))
	switch mode {
	case "", linuxKeystoreAuto:
		return linuxKeystoreAuto, nil
	case linuxKeystoreSecretSvc:
		return linuxKeystoreSecretSvc, nil
	case linuxKeystoreMachine:
		return linuxKeystoreMachine, nil
	default:
		return "", fmt.Errorf("%w: unsupported %s mode %q (expected %q, %q, or %q)", invalidStorage, linuxKeystoreEnv, mode, linuxKeystoreAuto, linuxKeystoreSecretSvc, linuxKeystoreMachine)
	}
}

func (linuxKeyStore) loadKey(dataDir string) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	switch mode {
	case linuxKeystoreMachine:
		return loadMachineBoundKey(dataDir)
	case linuxKeystoreSecretSvc:
		return loadSecretServiceKey(dataDir)
	default:
		// Auto mode: prefer Secret Service when available, and seamlessly fall
		// back to 0600 machine-bound encryption when headless/SSH/no-D-Bus or
		// when this dataDir was previously initialized in headless mode.
		key, ssErr := loadSecretServiceKey(dataDir)
		if ssErr == nil {
			return key, nil
		}
		if errors.Is(ssErr, errKeyNotFound) {
			mKey, mErr := loadMachineBoundKey(dataDir)
			if mErr == nil {
				return mKey, nil
			}
			return nil, errKeyNotFound
		}
		mKey, mErr := loadMachineBoundKey(dataDir)
		if mErr == nil || errors.Is(mErr, errKeyNotFound) {
			return mKey, mErr
		}
		return nil, ssErr
	}
}

func (linuxKeyStore) createKey(dataDir string) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	switch mode {
	case linuxKeystoreMachine:
		return createMachineBoundKey(dataDir)
	case linuxKeystoreSecretSvc:
		return createSecretServiceKey(dataDir)
	default:
		// If a machine-bound salt already exists for this dataDir, keep using
		// it rather than generating a conflicting Secret Service key.
		if existing, mErr := loadMachineBoundKey(dataDir); mErr == nil {
			zeroBytes(existing)
			return nil, errKeyExists
		}
		key, ssErr := createSecretServiceKey(dataDir)
		if ssErr == nil || errors.Is(ssErr, errKeyExists) {
			return key, ssErr
		}
		// Headless / SSH / no D-Bus fallback: use 0600 machine-bound AEAD
		// encryption so existing plaintext users upgrade smoothly without
		// reporting interruptions or plaintext fallback.
		mKey, mErr := createMachineBoundKey(dataDir)
		if mErr == nil || errors.Is(mErr, errKeyExists) {
			return mKey, mErr
		}
		return nil, ssErr
	}
}

func (linuxKeyStore) deleteKey(dataDir string) error {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return err
	}
	switch mode {
	case linuxKeystoreMachine:
		_ = os.Remove(filepath.Join(dataDir, linuxMachineSaltFile))
		return nil
	case linuxKeystoreSecretSvc:
		return deleteSecretServiceKey(dataDir)
	default:
		_ = os.Remove(filepath.Join(dataDir, linuxMachineSaltFile))
		return deleteSecretServiceKey(dataDir)
	}
}

func secretServiceUnavailableError(reason string) error {
	return fmt.Errorf(
		"%w: Linux Secret Service unavailable (%s); refusing plaintext fallback (unlock a desktop keyring or configure %s=%s for headless machine-bound encryption)",
		invalidStorage,
		reason,
		linuxKeystoreEnv,
		linuxKeystoreMachine,
	)
}

func resolveSecretTool() (string, error) {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		return "", secretServiceUnavailableError("DBUS_SESSION_BUS_ADDRESS is not set")
	}
	bin, err := linuxSecretToolLookPath()
	if err != nil || bin == "" {
		return "", secretServiceUnavailableError("secret-tool not found in PATH")
	}
	return bin, nil
}

func lookupSecretServiceAccount(bin, account string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, stderr, _, runErr := linuxSecretToolRunner(
		ctx,
		bin,
		nil,
		"lookup",
		"service", storageKeyService,
		"account", account,
	)
	if runErr != nil {
		errText := strings.TrimSpace(string(stderr))
		if errText == "" && len(bytes.TrimSpace(stdout)) == 0 {
			return nil, errKeyNotFound
		}
		return nil, secretServiceUnavailableError("secret-tool lookup failed")
	}
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return nil, errKeyNotFound
	}
	if len(trimmed) != masterKeySize*2 {
		return nil, fmt.Errorf("%w: malformed master key in Secret Service", invalidStorage)
	}
	key, decErr := hex.DecodeString(string(trimmed))
	if decErr != nil || len(key) != masterKeySize {
		return nil, fmt.Errorf("%w: invalid master key encoding in Secret Service", invalidStorage)
	}
	return key, nil
}

func loadSecretServiceKey(dataDir string) ([]byte, error) {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil, err
	}
	account := storageKeyAccount(dataDir)
	key, err := lookupSecretServiceAccount(bin, account)
	if errors.Is(err, errKeyNotFound) && account != storageKeyLegacyAccount && isDefaultDataDir(dataDir) {
		return lookupSecretServiceAccount(bin, storageKeyLegacyAccount)
	}
	return key, err
}

func createSecretServiceKey(dataDir string) ([]byte, error) {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil, err
	}
	// Double-check before calling `secret-tool store` because secret-tool
	// silently overwrites existing items with matching attributes.
	existing, lookupErr := loadSecretServiceKey(dataDir)
	if lookupErr == nil {
		zeroBytes(existing)
		return nil, errKeyExists
	}
	if !errors.Is(lookupErr, errKeyNotFound) {
		return nil, lookupErr
	}

	key, err := generateRandomKey()
	if err != nil {
		return nil, err
	}
	hexBytes := []byte(hex.EncodeToString(key))
	defer zeroBytes(hexBytes)

	account := storageKeyAccount(dataDir)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, runErr := linuxSecretToolRunner(
		ctx,
		bin,
		hexBytes,
		"store",
		"--label="+storageKeyLabel,
		"service", storageKeyService,
		"account", account,
	)
	if runErr != nil {
		zeroBytes(key)
		return nil, secretServiceUnavailableError("secret-tool store failed")
	}
	return key, nil
}

func clearSecretServiceAccount(bin, account string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, _ = linuxSecretToolRunner(
		ctx,
		bin,
		nil,
		"clear",
		"service", storageKeyService,
		"account", account,
	)
}

func deleteSecretServiceKey(dataDir string) error {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil
	}
	account := storageKeyAccount(dataDir)
	clearSecretServiceAccount(bin, account)
	if account != storageKeyLegacyAccount && isDefaultDataDir(dataDir) {
		clearSecretServiceAccount(bin, storageKeyLegacyAccount)
	}
	return nil
}

func readLinuxMachineID() (string, error) {
	for _, path := range linuxMachineIDPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(data))
		if len(id) >= 16 {
			return id, nil
		}
	}
	return "", fmt.Errorf("%w: machine-id unavailable for headless machine-bound keystore", invalidStorage)
}

func deriveMachineBoundKey(machineID string, uid int, salt []byte) []byte {
	mac := hmac.New(sha256.New, []byte(machineID))
	mac.Write([]byte(linuxMachineKDFDomain))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.Itoa(uid)))
	mac.Write([]byte{0})
	mac.Write(salt)
	return mac.Sum(nil)
}

func loadMachineBoundKey(dataDir string) ([]byte, error) {
	machineID, err := readLinuxMachineID()
	if err != nil {
		return nil, err
	}
	raw, err := readFile(filepath.Join(dataDir, linuxMachineSaltFile), 256)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errKeyNotFound
	}
	if err != nil {
		return nil, invalidStorage
	}
	salt, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(salt) != linuxMachineSaltLen {
		return nil, invalidStorage
	}
	defer zeroBytes(salt)
	return deriveMachineBoundKey(machineID, currentUIDFunc(), salt), nil
}

func createMachineBoundKey(dataDir string) ([]byte, error) {
	machineID, err := readLinuxMachineID()
	if err != nil {
		return nil, err
	}
	salt := make([]byte, linuxMachineSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, invalidStorage
	}
	defer zeroBytes(salt)

	saltPath := filepath.Join(dataDir, linuxMachineSaltFile)
	f, err := os.OpenFile(saltPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil, errKeyExists
	}
	if err != nil {
		return nil, invalidStorage
	}
	encoded := hex.EncodeToString(salt)
	_, writeErr := f.WriteString(encoded)
	if writeErr == nil {
		writeErr = f.Chmod(0600)
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(saltPath)
		return nil, invalidStorage
	}
	return deriveMachineBoundKey(machineID, currentUIDFunc(), salt), nil
}
