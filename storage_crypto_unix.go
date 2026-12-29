//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
)

const (
	masterKeySize           = 32
	envelopeVersion         = byte(1)
	envelopeNonce           = 12
	storageKeyService       = "agy-family-usage"
	storageKeyLegacyAccount = "storage-master-key"
	storageKeyAccountPrefix = "storage-master-key:"
	storageKeyLabel         = "agy-family-usage-master-key"
)

var (
	envelopeMagic = []byte{'A', 'G', 'Y', 'E', 'N', 'V', 0x00}
	aadPrefix     = []byte("agy-family-usage-envelope\x00")

	errKeyNotFound = errors.New("master key not found")
	errKeyExists   = errors.New("master key already exists")
)

type storageKeyStore interface {
	loadKey(dataDir string) ([]byte, error)
	createKey(dataDir string) ([]byte, error)
	deleteKey(dataDir string) error
}

// lockedStorageKeyStore is an optional interface implemented by keystores that
// need to know whether acquireStorageKeyLock(dataDir) is already held by the
// caller (for example, to backfill backend metadata without re-acquiring the
// non-reentrant storageKeyCreateMu mutex).
type lockedStorageKeyStore interface {
	loadKeyLocked(dataDir string) ([]byte, error)
}

func loadKeyFromStoreLocked(store storageKeyStore, dataDir string) ([]byte, error) {
	if lockedStore, ok := store.(lockedStorageKeyStore); ok {
		return lockedStore.loadKeyLocked(dataDir)
	}
	return store.loadKey(dataDir)
}

var (
	unixKeyStoreMu      sync.RWMutex
	storageKeyCreateMu  sync.Mutex
	unixKeyStore        storageKeyStore = newPlatformKeyStore()
	masterKeyCache                      = map[string][]byte{}
	masterKeyCacheEpoch uint64
	masterKeyCacheGen   = map[string]uint64{}
)

// canonicalDataDir normalizes dataDir by resolving symlinks along the longest
// existing ancestor prefix so the fingerprint is identical before and after
// the leaf directory is created.
func canonicalDataDir(dataDir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(dataDir))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	cur := cleaned
	var suffix []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			cleaned = filepath.Clean(resolved)
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	if runtime.GOOS == "darwin" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

func defaultUnixDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || !localPath(home) {
		return ""
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "agy-family-usage")
	}
	local := filepath.Join(home, ".local", "share")
	if custom := os.Getenv("XDG_DATA_HOME"); localPath(custom) {
		local = custom
	}
	return filepath.Join(local, "agy-family-usage")
}

func isDefaultDataDir(dataDir string) bool {
	def := defaultUnixDataDir()
	if def == "" {
		return false
	}
	return canonicalDataDir(dataDir) == canonicalDataDir(def)
}

// storageKeyAccount scopes each keystore entry to the canonicalized dataDir so
// multiple instances or tests never collide or delete each other's master key.
func storageKeyAccount(dataDir string) string {
	canon := canonicalDataDir(dataDir)
	if canon == "" {
		return storageKeyLegacyAccount
	}
	sum := sha256.Sum256([]byte(canon))
	return storageKeyAccountPrefix + hex.EncodeToString(sum[:8])
}

// acquireStorageKeyLock takes both an in-process mutex and a blocking
// cross-process flock inside dataDir to serialize first-time master key
// creation and in-place legacy plaintext migration.
func acquireStorageKeyLock(dataDir string) (func(), error) {
	storageKeyCreateMu.Lock()
	if err := ensureDataDir(dataDir); err != nil {
		storageKeyCreateMu.Unlock()
		return nil, err
	}
	lockPath := filepath.Join(dataDir, storageKeyLockFile)
	if err := rejectSymlinkFile(lockPath); err != nil {
		storageKeyCreateMu.Unlock()
		return nil, err
	}
	handle, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		storageKeyCreateMu.Unlock()
		return nil, invalidStorage
	}
	if err := syscall.Flock(int(handle.Fd()), syscall.LOCK_EX); err != nil {
		_ = handle.Close()
		storageKeyCreateMu.Unlock()
		return nil, invalidStorage
	}
	return func() {
		_ = syscall.Flock(int(handle.Fd()), syscall.LOCK_UN)
		_ = handle.Close()
		storageKeyCreateMu.Unlock()
	}, nil
}

func setUnixKeyStore(store storageKeyStore) func() {
	unixKeyStoreMu.Lock()
	prev := unixKeyStore
	unixKeyStore = store
	clearMasterKeyCacheLocked()
	unixKeyStoreMu.Unlock()
	return func() {
		unixKeyStoreMu.Lock()
		unixKeyStore = prev
		clearMasterKeyCacheLocked()
		unixKeyStoreMu.Unlock()
	}
}

func resetMasterKeyCache() {
	unixKeyStoreMu.Lock()
	clearMasterKeyCacheLocked()
	unixKeyStoreMu.Unlock()
}

func clearMasterKeyCacheLocked() {
	for k, v := range masterKeyCache {
		zeroBytes(v)
		delete(masterKeyCache, k)
	}
	masterKeyCacheEpoch++
	clear(masterKeyCacheGen)
}

func evictMasterKeyCacheLocked(cacheKey string) {
	if old, ok := masterKeyCache[cacheKey]; ok {
		zeroBytes(old)
		delete(masterKeyCache, cacheKey)
	}
	masterKeyCacheGen[cacheKey]++
}

func storeMasterKeyCache(cacheKey string, store storageKeyStore, epoch, gen uint64, key []byte) {
	unixKeyStoreMu.Lock()
	if unixKeyStore == store && masterKeyCacheEpoch == epoch && masterKeyCacheGen[cacheKey] == gen {
		if old, ok := masterKeyCache[cacheKey]; ok {
			zeroBytes(old)
		}
		masterKeyCache[cacheKey] = bytes.Clone(key)
	}
	unixKeyStoreMu.Unlock()
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func hasEnvelopeMagic(data []byte) bool {
	return len(data) >= len(envelopeMagic) && bytes.Equal(data[:len(envelopeMagic)], envelopeMagic)
}

func fileHasEncryptedEnvelope(path string, buf []byte) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, invalidStorage
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: state file cannot be a symlink or non-regular file", invalidStorage)
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, invalidStorage
	}
	n, readErr := io.ReadFull(f, buf)
	_ = f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return false, invalidStorage
	}
	return n >= len(envelopeMagic) && hasEnvelopeMagic(buf[:n]), nil
}

// hasExistingEncryptedStateFiles performs a read-only scan of protectedStorageFiles
// and storageSealFile without acquiring any business locks.
func hasExistingEncryptedStateFiles(dataDir string) (bool, error) {
	buf := make([]byte, len(envelopeMagic))
	for _, name := range protectedStorageFiles {
		hasEnc, err := fileHasEncryptedEnvelope(filepath.Join(dataDir, name), buf)
		if err != nil || hasEnc {
			return hasEnc, err
		}
	}
	return fileHasEncryptedEnvelope(filepath.Join(dataDir, storageSealFile), buf)
}

func envelopeAAD(version byte, name string) []byte {
	base := filepath.Base(name)
	aad := make([]byte, 0, len(aadPrefix)+2+len(base))
	aad = append(aad, aadPrefix...)
	aad = append(aad, version, 0x00)
	aad = append(aad, base...)
	return aad
}

func sealEnvelope(key []byte, name string, plaintext []byte) ([]byte, error) {
	if len(key) != masterKeySize {
		return nil, invalidStorage
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalidStorage
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, invalidStorage
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, invalidStorage
	}
	aad := envelopeAAD(envelopeVersion, name)
	headerLen := len(envelopeMagic) + 1 + len(nonce)
	out := make([]byte, headerLen, headerLen+len(plaintext)+gcm.Overhead())
	copy(out, envelopeMagic)
	out[len(envelopeMagic)] = envelopeVersion
	copy(out[len(envelopeMagic)+1:], nonce)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

func openEnvelope(key []byte, name string, data []byte) ([]byte, error) {
	if len(key) != masterKeySize || !hasEnvelopeMagic(data) {
		return nil, invalidStorage
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalidStorage
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, invalidStorage
	}
	headerLen := len(envelopeMagic) + 1 + gcm.NonceSize()
	if len(data) < headerLen+gcm.Overhead() {
		return nil, invalidStorage
	}
	ver := data[len(envelopeMagic)]
	if ver != envelopeVersion {
		return nil, invalidStorage
	}
	nonce := data[len(envelopeMagic)+1 : headerLen]
	ciphertext := data[headerLen:]
	aad := envelopeAAD(ver, name)
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, invalidStorage
	}
	return plain, nil
}

func generateRandomKey() ([]byte, error) {
	key := make([]byte, masterKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("%w: failed to generate random key", invalidStorage)
	}
	return key, nil
}

// masterKeyPresent reports whether a master key already exists for dataDir in
// the in-process cache or backing platform keystore. If the keystore returns
// an error other than errKeyNotFound (for example, a locked keychain or D-Bus
// outage), it fails closed by returning true so callers never downgrade to
// plaintext decoding.
func masterKeyPresent(dataDir string) bool {
	return masterKeyPresentWithLock(dataDir, false)
}

// masterKeyPresentLocked is the lock-held variant of masterKeyPresent for
// callers that already hold acquireStorageKeyLock(dataDir).
func masterKeyPresentLocked(dataDir string) bool {
	return masterKeyPresentWithLock(dataDir, true)
}

func masterKeyPresentWithLock(dataDir string, locked bool) bool {
	cacheKey := canonicalDataDir(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		unixKeyStoreMu.RUnlock()
		return true
	}
	store := unixKeyStore
	unixKeyStoreMu.RUnlock()
	if store == nil {
		return true
	}
	var (
		key []byte
		err error
	)
	if locked {
		key, err = loadKeyFromStoreLocked(store, dataDir)
	} else {
		key, err = store.loadKey(dataDir)
	}
	if err == nil {
		valid := len(key) == masterKeySize
		zeroBytes(key)
		return valid
	}
	return !errors.Is(err, errKeyNotFound)
}

func getMasterKey(dataDir string) ([]byte, error) {
	key, _, err := getMasterKeyWithLock(dataDir, false)
	return key, err
}

// getMasterKeyLocked is the lock-held variant of getMasterKey for callers that
// already hold acquireStorageKeyLock(dataDir).
func getMasterKeyLocked(dataDir string) ([]byte, error) {
	key, _, err := getMasterKeyWithLock(dataDir, true)
	return key, err
}

func getMasterKeyWithLock(dataDir string, locked bool) ([]byte, bool, error) {
	cacheKey := canonicalDataDir(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		keyCopy := bytes.Clone(cached)
		unixKeyStoreMu.RUnlock()
		return keyCopy, true, nil
	}
	store := unixKeyStore
	epoch := masterKeyCacheEpoch
	gen := masterKeyCacheGen[cacheKey]
	unixKeyStoreMu.RUnlock()

	if store == nil {
		return nil, false, invalidStorage
	}
	var (
		key []byte
		err error
	)
	if locked {
		key, err = loadKeyFromStoreLocked(store, dataDir)
	} else {
		key, err = store.loadKey(dataDir)
	}
	if err != nil {
		if errors.Is(err, errKeyNotFound) {
			return nil, false, invalidStorage
		}
		if errors.Is(err, invalidStorage) {
			return nil, false, err
		}
		return nil, false, invalidStorage
	}
	if len(key) != masterKeySize {
		zeroBytes(key)
		return nil, false, invalidStorage
	}

	storeMasterKeyCache(cacheKey, store, epoch, gen, key)
	return key, false, nil
}

func reloadMasterKeyWithLock(dataDir string, locked bool) ([]byte, error) {
	cacheKey := canonicalDataDir(dataDir)
	unixKeyStoreMu.Lock()
	evictMasterKeyCacheLocked(cacheKey)
	store := unixKeyStore
	epoch := masterKeyCacheEpoch
	gen := masterKeyCacheGen[cacheKey]
	unixKeyStoreMu.Unlock()

	if store == nil {
		return nil, invalidStorage
	}
	var (
		key []byte
		err error
	)
	if locked {
		key, err = loadKeyFromStoreLocked(store, dataDir)
	} else {
		key, err = store.loadKey(dataDir)
	}
	if err != nil {
		if errors.Is(err, errKeyNotFound) {
			return nil, invalidStorage
		}
		if errors.Is(err, invalidStorage) {
			return nil, err
		}
		return nil, invalidStorage
	}
	if len(key) != masterKeySize {
		zeroBytes(key)
		return nil, invalidStorage
	}

	storeMasterKeyCache(cacheKey, store, epoch, gen, key)
	return key, nil
}

func getOrCreateMasterKey(dataDir string) ([]byte, error) {
	cacheKey := canonicalDataDir(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		keyCopy := bytes.Clone(cached)
		unixKeyStoreMu.RUnlock()
		return keyCopy, nil
	}
	store := unixKeyStore
	epoch := masterKeyCacheEpoch
	gen := masterKeyCacheGen[cacheKey]
	unixKeyStoreMu.RUnlock()

	if store == nil {
		return nil, invalidStorage
	}
	key, err := store.loadKey(dataDir)
	if err == nil {
		if len(key) != masterKeySize {
			zeroBytes(key)
			return nil, invalidStorage
		}
		storeMasterKeyCache(cacheKey, store, epoch, gen, key)
		return key, nil
	}
	if !errors.Is(err, errKeyNotFound) {
		if errors.Is(err, invalidStorage) {
			return nil, err
		}
		return nil, invalidStorage
	}

	unlock, lockErr := acquireStorageKeyLock(dataDir)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()
	return getOrCreateMasterKeyLocked(dataDir)
}

// getOrCreateMasterKeyLocked requires the caller to hold acquireStorageKeyLock(dataDir).
// It double-checks both the in-process cache and backing keystore before
// creating a new master key so concurrent processes can never overwrite an
// already-created key.
func getOrCreateMasterKeyLocked(dataDir string) ([]byte, error) {
	cacheKey := canonicalDataDir(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		keyCopy := bytes.Clone(cached)
		unixKeyStoreMu.RUnlock()
		return keyCopy, nil
	}
	store := unixKeyStore
	epoch := masterKeyCacheEpoch
	gen := masterKeyCacheGen[cacheKey]
	unixKeyStoreMu.RUnlock()

	if store == nil {
		return nil, invalidStorage
	}
	key, err := loadKeyFromStoreLocked(store, dataDir)
	if errors.Is(err, errKeyNotFound) {
		hasEnc, encErr := hasExistingEncryptedStateFiles(dataDir)
		if encErr != nil {
			return nil, encErr
		}
		if hasEnc {
			return nil, fmt.Errorf(
				"%w: master key missing for data directory with existing encrypted files (restore your system keystore or run `agy-usage stop --consent` and re-join)",
				invalidStorage,
			)
		}
		key, err = store.createKey(dataDir)
		if errors.Is(err, errKeyExists) {
			key, err = loadKeyFromStoreLocked(store, dataDir)
		}
	}
	if err != nil {
		if errors.Is(err, invalidStorage) {
			return nil, err
		}
		return nil, invalidStorage
	}
	if len(key) != masterKeySize {
		zeroBytes(key)
		return nil, invalidStorage
	}

	storeMasterKeyCache(cacheKey, store, epoch, gen, key)
	return key, nil
}

func evictMasterKeyCache(cacheKey string) {
	unixKeyStoreMu.Lock()
	evictMasterKeyCacheLocked(cacheKey)
	unixKeyStoreMu.Unlock()
}

func deleteMasterKey(dataDir string) {
	cacheKey := canonicalDataDir(dataDir)
	if validateExistingDataDir(dataDir) != nil {
		evictMasterKeyCache(cacheKey)
		return
	}
	unlock, lockErr := acquireStorageKeyLock(dataDir)
	if lockErr != nil {
		evictMasterKeyCache(cacheKey)
		return
	}
	defer unlock()

	unixKeyStoreMu.Lock()
	store := unixKeyStore
	evictMasterKeyCacheLocked(cacheKey)
	unixKeyStoreMu.Unlock()
	if store != nil {
		_ = store.deleteKey(dataDir)
	}
	// Evict again before releasing .storage-key.lock in case a concurrent
	// lockless loadKey fast-path repopulated the cache while deleteKey ran.
	evictMasterKeyCache(cacheKey)
}
