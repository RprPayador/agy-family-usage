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
	linuxKeystoreEnv        = "AGY_FAMILY_USAGE_KEYSTORE"
	linuxKeystoreSecretSvc  = "secret-service"
	linuxKeystoreMachine    = "machine"
	linuxStorageKeyService  = "agy-family-usage"
	linuxStorageKeyAccount  = "storage-master-key"
	linuxStorageKeyLabel    = "agy-family-usage-master-key"
	linuxMachineSaltFile    = ".master.salt"
	linuxMachineSaltLen     = 32
	linuxMachineKDFDomain   = "agy-family-usage-machine-key-v1"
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
	case "", linuxKeystoreSecretSvc:
		return linuxKeystoreSecretSvc, nil
	case linuxKeystoreMachine:
		return linuxKeystoreMachine, nil
	default:
		return "", fmt.Errorf("%w: unsupported %s mode %q (expected %q or %q)", invalidStorage, linuxKeystoreEnv, mode, linuxKeystoreSecretSvc, linuxKeystoreMachine)
	}
}

func (linuxKeyStore) loadKey(dataDir string) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	if mode == linuxKeystoreMachine {
		return loadMachineBoundKey(dataDir)
	}
	return loadSecretServiceKey()
}

func (linuxKeyStore) createKey(dataDir string) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	if mode == linuxKeystoreMachine {
		return createMachineBoundKey(dataDir)
	}
	return createSecretServiceKey()
}

func (linuxKeyStore) deleteKey(dataDir string) error {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return err
	}
	if mode == linuxKeystoreMachine {
		_ = os.Remove(filepath.Join(dataDir, linuxMachineSaltFile))
		return nil
	}
	return deleteSecretServiceKey()
}

func secretServiceUnavailableError(reason string) error {
	return fmt.Errorf(
		"%w: Linux Secret Service unavailable (%s); refusing plaintext fallback (unlock a desktop keyring or explicitly opt in with %s=%s for headless machine-bound encryption)",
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

func loadSecretServiceKey() ([]byte, error) {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, stderr, _, runErr := linuxSecretToolRunner(
		ctx,
		bin,
		nil,
		"lookup",
		"service", linuxStorageKeyService,
		"account", linuxStorageKeyAccount,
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

func createSecretServiceKey() ([]byte, error) {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil, err
	}
	key, err := generateRandomKey()
	if err != nil {
		return nil, err
	}
	hexBytes := []byte(hex.EncodeToString(key))
	defer zeroBytes(hexBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, runErr := linuxSecretToolRunner(
		ctx,
		bin,
		hexBytes,
		"store",
		"--label="+linuxStorageKeyLabel,
		"service", linuxStorageKeyService,
		"account", linuxStorageKeyAccount,
	)
	if runErr != nil {
		zeroBytes(key)
		return nil, secretServiceUnavailableError("secret-tool store failed")
	}
	return key, nil
}

func deleteSecretServiceKey() error {
	bin, err := resolveSecretTool()
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, _ = linuxSecretToolRunner(
		ctx,
		bin,
		nil,
		"clear",
		"service", linuxStorageKeyService,
		"account", linuxStorageKeyAccount,
	)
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
