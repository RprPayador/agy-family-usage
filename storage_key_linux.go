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
	linuxKeystoreEnv         = "AGY_FAMILY_USAGE_KEYSTORE"
	linuxKeystoreAuto        = "auto"
	linuxKeystoreSecretSvc   = "secret-service"
	linuxKeystoreMachine     = "machine"
	linuxKeystoreBackendFile = ".keystore-backend"
	linuxMachineSaltFile     = ".master.salt"
	linuxMachineSaltLen      = 32
	linuxMachineKDFDomain    = "agy-family-usage-machine-key-v1"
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

func readLinuxKeystoreBackend(dataDir string) (string, error) {
	path := filepath.Join(dataDir, linuxKeystoreBackendFile)
	if err := rejectSymlinkFile(path); err != nil {
		return "", err
	}
	raw, err := readFile(path, 64)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", invalidStorage
	}
	backend := strings.ToLower(strings.TrimSpace(string(raw)))
	switch backend {
	case linuxKeystoreSecretSvc, linuxKeystoreMachine:
		return backend, nil
	default:
		return "", fmt.Errorf("%w: invalid keystore backend metadata in %s", invalidStorage, linuxKeystoreBackendFile)
	}
}

func writeLinuxKeystoreBackendLocked(dataDir, backend string) error {
	if backend != linuxKeystoreSecretSvc && backend != linuxKeystoreMachine {
		return invalidStorage
	}
	path := filepath.Join(dataDir, linuxKeystoreBackendFile)
	if err := rejectSymlinkFile(path); err != nil {
		return err
	}
	existing, err := readLinuxKeystoreBackend(dataDir)
	if err != nil {
		return err
	}
	if existing != "" {
		if existing == backend {
			return nil
		}
		return keystoreBackendConflictError(existing, backend)
	}
	return writeAtomicMode(path, []byte(backend+"\n"), 0600)
}

func backfillLinuxKeystoreBackend(dataDir, backend string, locked bool) error {
	if locked {
		return writeLinuxKeystoreBackendLocked(dataDir, backend)
	}
	unlock, err := acquireStorageKeyLock(dataDir)
	if err != nil {
		return err
	}
	defer unlock()
	return writeLinuxKeystoreBackendLocked(dataDir, backend)
}

func hasMachineSaltFile(dataDir string) (bool, error) {
	saltPath := filepath.Join(dataDir, linuxMachineSaltFile)
	info, err := os.Lstat(saltPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, invalidStorage
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s cannot be a symlink or non-regular file", invalidStorage, linuxMachineSaltFile)
	}
	return true, nil
}

func hasExistingEncryptedStateFiles(dataDir string) (bool, error) {
	buf := make([]byte, len(envelopeMagic))
	for _, name := range protectedStorageFiles {
		path := filepath.Join(dataDir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, invalidStorage
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("%w: state file cannot be a symlink or non-regular file", invalidStorage)
		}
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, invalidStorage
		}
		n, readErr := io.ReadFull(f, buf)
		_ = f.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return false, invalidStorage
		}
		if n >= len(envelopeMagic) && hasEnvelopeMagic(buf[:n]) {
			return true, nil
		}
	}
	return false, nil
}

func (linuxKeyStore) loadKey(dataDir string) ([]byte, error) {
	return loadLinuxKey(dataDir, false)
}

func (linuxKeyStore) loadKeyLocked(dataDir string) ([]byte, error) {
	return loadLinuxKey(dataDir, true)
}

func loadLinuxKey(dataDir string, locked bool) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	bound, err := readLinuxKeystoreBackend(dataDir)
	if err != nil {
		return nil, err
	}
	switch mode {
	case linuxKeystoreMachine:
		if bound != "" && bound != linuxKeystoreMachine {
			return nil, keystoreBackendConflictError(bound, linuxKeystoreMachine)
		}
		key, mErr := loadMachineBoundKey(dataDir)
		if mErr == nil {
			if bound == "" {
				if bfErr := backfillLinuxKeystoreBackend(dataDir, linuxKeystoreMachine, locked); bfErr != nil {
					zeroBytes(key)
					return nil, bfErr
				}
			}
			return key, nil
		}
		if errors.Is(mErr, errKeyNotFound) {
			hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
			if encErr != nil {
				return nil, encErr
			}
			if hasEnc {
				if bound == "" {
					return nil, keystoreBackendConflictError(linuxKeystoreSecretSvc, linuxKeystoreMachine)
				}
				return nil, missingMachineSaltError()
			}
		}
		return nil, mErr

	case linuxKeystoreSecretSvc:
		if bound != "" && bound != linuxKeystoreSecretSvc {
			return nil, keystoreBackendConflictError(bound, linuxKeystoreSecretSvc)
		}
		if bound == "" {
			hasSalt, saltErr := hasMachineSaltFile(dataDir)
			if saltErr != nil {
				return nil, saltErr
			}
			if hasSalt {
				return nil, keystoreBackendConflictError(linuxKeystoreMachine, linuxKeystoreSecretSvc)
			}
		}
		key, ssErr := loadSecretServiceKey(dataDir)
		if ssErr == nil {
			if bound == "" {
				if bfErr := backfillLinuxKeystoreBackend(dataDir, linuxKeystoreSecretSvc, locked); bfErr != nil {
					zeroBytes(key)
					return nil, bfErr
				}
			}
			return key, nil
		}
		if bound == linuxKeystoreSecretSvc && !errors.Is(ssErr, errKeyNotFound) {
			return nil, boundSecretServiceUnavailableError(ssErr)
		}
		return nil, ssErr

	default:
		// Auto mode: honor persisted backend binding strictly to prevent
		// split-brain dual master keys across desktop and headless sessions.
		switch bound {
		case linuxKeystoreSecretSvc:
			key, ssErr := loadSecretServiceKey(dataDir)
			if ssErr == nil {
				return key, nil
			}
			if errors.Is(ssErr, errKeyNotFound) {
				hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
				if encErr != nil {
					return nil, encErr
				}
				if hasEnc {
					return nil, fmt.Errorf(
						"%w: Linux Secret Service key missing for data directory bound to %s keystore (restore your desktop keyring or run `agy-usage stop --consent` and re-join)",
						invalidStorage,
						linuxKeystoreSecretSvc,
					)
				}
				return nil, errKeyNotFound
			}
			return nil, boundSecretServiceUnavailableError(ssErr)

		case linuxKeystoreMachine:
			key, mErr := loadMachineBoundKey(dataDir)
			if mErr == nil {
				return key, nil
			}
			if errors.Is(mErr, errKeyNotFound) {
				hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
				if encErr != nil {
					return nil, encErr
				}
				if hasEnc {
					return nil, missingMachineSaltError()
				}
				return nil, errKeyNotFound
			}
			return nil, mErr
		}

		// Unbound dataDir (fresh, legacy plaintext, or pre-upgrade encrypted):
		// try Secret Service first, then check existing .master.salt.
		key, ssErr := loadSecretServiceKey(dataDir)
		if ssErr == nil {
			if bfErr := backfillLinuxKeystoreBackend(dataDir, linuxKeystoreSecretSvc, locked); bfErr != nil {
				zeroBytes(key)
				return nil, bfErr
			}
			return key, nil
		}

		hasSalt, saltErr := hasMachineSaltFile(dataDir)
		if saltErr != nil {
			return nil, saltErr
		}
		if hasSalt {
			mKey, mErr := loadMachineBoundKey(dataDir)
			if mErr != nil {
				return nil, mErr
			}
			if bfErr := backfillLinuxKeystoreBackend(dataDir, linuxKeystoreMachine, locked); bfErr != nil {
				zeroBytes(mKey)
				return nil, bfErr
			}
			return mKey, nil
		}

		if errors.Is(ssErr, errKeyNotFound) {
			return nil, errKeyNotFound
		}

		// Secret Service is unavailable and neither .keystore-backend nor
		// .master.salt exists. Fail closed if any protected AEAD ciphertext
		// already exists (pre-upgrade desktop directory).
		hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
		if encErr != nil {
			return nil, encErr
		}
		if hasEnc {
			return nil, boundSecretServiceUnavailableError(ssErr)
		}
		return nil, errKeyNotFound
	}
}

func (linuxKeyStore) createKey(dataDir string) ([]byte, error) {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return nil, err
	}
	bound, err := readLinuxKeystoreBackend(dataDir)
	if err != nil {
		return nil, err
	}
	switch mode {
	case linuxKeystoreMachine:
		if bound != "" && bound != linuxKeystoreMachine {
			return nil, keystoreBackendConflictError(bound, linuxKeystoreMachine)
		}
		hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
		if encErr != nil {
			return nil, encErr
		}
		if hasEnc {
			hasSalt, saltErr := hasMachineSaltFile(dataDir)
			if saltErr != nil {
				return nil, saltErr
			}
			if !hasSalt {
				if bound == "" {
					return nil, keystoreBackendConflictError(linuxKeystoreSecretSvc, linuxKeystoreMachine)
				}
				return nil, missingMachineSaltError()
			}
		}
		key, mErr := createMachineBoundKey(dataDir)
		if mErr != nil {
			return nil, mErr
		}
		if metaErr := writeLinuxKeystoreBackendLocked(dataDir, linuxKeystoreMachine); metaErr != nil {
			zeroBytes(key)
			_ = os.Remove(filepath.Join(dataDir, linuxMachineSaltFile))
			return nil, metaErr
		}
		return key, nil

	case linuxKeystoreSecretSvc:
		if bound != "" && bound != linuxKeystoreSecretSvc {
			return nil, keystoreBackendConflictError(bound, linuxKeystoreSecretSvc)
		}
		if bound == "" {
			hasSalt, saltErr := hasMachineSaltFile(dataDir)
			if saltErr != nil {
				return nil, saltErr
			}
			if hasSalt {
				return nil, keystoreBackendConflictError(linuxKeystoreMachine, linuxKeystoreSecretSvc)
			}
		}
		key, ssErr := createSecretServiceKey(dataDir)
		if ssErr != nil {
			if bound == linuxKeystoreSecretSvc && !errors.Is(ssErr, errKeyExists) {
				return nil, boundSecretServiceUnavailableError(ssErr)
			}
			return nil, ssErr
		}
		if metaErr := writeLinuxKeystoreBackendLocked(dataDir, linuxKeystoreSecretSvc); metaErr != nil {
			zeroBytes(key)
			_ = deleteSecretServiceKey(dataDir)
			return nil, metaErr
		}
		return key, nil

	default:
		switch bound {
		case linuxKeystoreSecretSvc:
			key, ssErr := createSecretServiceKey(dataDir)
			if ssErr != nil {
				if errors.Is(ssErr, errKeyExists) {
					return nil, errKeyExists
				}
				return nil, boundSecretServiceUnavailableError(ssErr)
			}
			return key, nil

		case linuxKeystoreMachine:
			hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
			if encErr != nil {
				return nil, encErr
			}
			if hasEnc {
				hasSalt, saltErr := hasMachineSaltFile(dataDir)
				if saltErr != nil {
					return nil, saltErr
				}
				if !hasSalt {
					return nil, missingMachineSaltError()
				}
			}
			return createMachineBoundKey(dataDir)
		}

		// If a machine-bound salt already exists for this dataDir, keep using
		// it rather than generating a conflicting Secret Service key.
		hasSalt, saltErr := hasMachineSaltFile(dataDir)
		if saltErr != nil {
			return nil, saltErr
		}
		if hasSalt {
			return nil, errKeyExists
		}

		key, ssErr := createSecretServiceKey(dataDir)
		if ssErr == nil {
			if metaErr := writeLinuxKeystoreBackendLocked(dataDir, linuxKeystoreSecretSvc); metaErr != nil {
				zeroBytes(key)
				_ = deleteSecretServiceKey(dataDir)
				return nil, metaErr
			}
			return key, nil
		}
		if errors.Is(ssErr, errKeyExists) {
			return nil, errKeyExists
		}

		// Refuse headless fallback if protected AEAD ciphertext already exists
		// in this directory without .master.salt (pre-upgrade desktop directory).
		hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
		if encErr != nil {
			return nil, encErr
		}
		if hasEnc {
			return nil, boundSecretServiceUnavailableError(ssErr)
		}

		// Headless / SSH / no D-Bus fallback for fresh or legacy plaintext
		// directories: use 0600 machine-bound AEAD encryption and pin backend.
		mKey, mErr := createMachineBoundKey(dataDir)
		if mErr == nil {
			if metaErr := writeLinuxKeystoreBackendLocked(dataDir, linuxKeystoreMachine); metaErr != nil {
				zeroBytes(mKey)
				_ = os.Remove(filepath.Join(dataDir, linuxMachineSaltFile))
				return nil, metaErr
			}
			return mKey, nil
		}
		if errors.Is(mErr, errKeyExists) {
			return nil, errKeyExists
		}
		return nil, ssErr
	}
}

func (linuxKeyStore) deleteKey(dataDir string) error {
	mode, err := linuxKeystoreMode()
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dataDir, linuxKeystoreBackendFile))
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

type errSecretServiceUnavailable struct {
	reason string
}

func (e errSecretServiceUnavailable) Error() string {
	return fmt.Sprintf(
		"%s: Linux Secret Service unavailable (%s); refusing plaintext fallback (unlock a desktop keyring, run in a D-Bus session, or run `agy-usage stop --consent` and re-join with %s=%s)",
		invalidStorage.Error(),
		e.reason,
		linuxKeystoreEnv,
		linuxKeystoreMachine,
	)
}

func (e errSecretServiceUnavailable) Unwrap() error {
	return invalidStorage
}

func secretServiceUnavailableError(reason string) error {
	return errSecretServiceUnavailable{reason: reason}
}

func boundSecretServiceUnavailableError(ssErr error) error {
	var unavail errSecretServiceUnavailable
	if errors.As(ssErr, &unavail) {
		return fmt.Errorf(
			"%w: Linux Secret Service unavailable (%s) for data directory bound to %s keystore; refusing fallback to %s (unlock your desktop keyring, run in a D-Bus session, or run `agy-usage stop --consent` and re-join with %s=%s)",
			invalidStorage,
			unavail.reason,
			linuxKeystoreSecretSvc,
			linuxKeystoreMachine,
			linuxKeystoreEnv,
			linuxKeystoreMachine,
		)
	}
	return ssErr
}

func keystoreBackendConflictError(bound, requested string) error {
	return fmt.Errorf(
		"%w: data directory is bound to %s keystore, conflicting with %s=%s (unset %s, use %s=%s, or run `agy-usage stop --consent` before re-joining with %s=%s)",
		invalidStorage,
		bound,
		linuxKeystoreEnv,
		requested,
		linuxKeystoreEnv,
		linuxKeystoreEnv,
		bound,
		linuxKeystoreEnv,
		requested,
	)
}

func missingMachineSaltError() error {
	return fmt.Errorf(
		"%w: machine keystore salt %s missing for data directory bound to %s keystore with existing encrypted files (restore %s or run `agy-usage stop --consent` and re-join)",
		invalidStorage,
		linuxMachineSaltFile,
		linuxKeystoreMachine,
		linuxMachineSaltFile,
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
