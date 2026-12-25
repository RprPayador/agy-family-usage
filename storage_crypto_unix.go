//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
)

const (
	masterKeySize   = 32
	envelopeVersion = byte(1)
	envelopeNonce   = 12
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

var (
	unixKeyStoreMu sync.RWMutex
	unixKeyStore   storageKeyStore = newPlatformKeyStore()
	masterKeyCache                 = map[string][]byte{}
)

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
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func hasEnvelopeMagic(data []byte) bool {
	return len(data) >= len(envelopeMagic) && bytes.Equal(data[:len(envelopeMagic)], envelopeMagic)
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

func getMasterKey(dataDir string) ([]byte, error) {
	cacheKey := filepath.Clean(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		keyCopy := bytes.Clone(cached)
		unixKeyStoreMu.RUnlock()
		return keyCopy, nil
	}
	store := unixKeyStore
	unixKeyStoreMu.RUnlock()

	if store == nil {
		return nil, invalidStorage
	}
	key, err := store.loadKey(dataDir)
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

	unixKeyStoreMu.Lock()
	if unixKeyStore == store {
		if old, ok := masterKeyCache[cacheKey]; ok {
			zeroBytes(old)
		}
		masterKeyCache[cacheKey] = bytes.Clone(key)
	}
	unixKeyStoreMu.Unlock()
	return key, nil
}

func getOrCreateMasterKey(dataDir string) ([]byte, error) {
	cacheKey := filepath.Clean(dataDir)
	unixKeyStoreMu.RLock()
	if cached, ok := masterKeyCache[cacheKey]; ok && len(cached) == masterKeySize {
		keyCopy := bytes.Clone(cached)
		unixKeyStoreMu.RUnlock()
		return keyCopy, nil
	}
	store := unixKeyStore
	unixKeyStoreMu.RUnlock()

	if store == nil {
		return nil, invalidStorage
	}
	key, err := store.loadKey(dataDir)
	if errors.Is(err, errKeyNotFound) {
		key, err = store.createKey(dataDir)
		if errors.Is(err, errKeyExists) {
			key, err = store.loadKey(dataDir)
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

	unixKeyStoreMu.Lock()
	if unixKeyStore == store {
		if old, ok := masterKeyCache[cacheKey]; ok {
			zeroBytes(old)
		}
		masterKeyCache[cacheKey] = bytes.Clone(key)
	}
	unixKeyStoreMu.Unlock()
	return key, nil
}

func deleteMasterKey(dataDir string) {
	cacheKey := filepath.Clean(dataDir)
	unixKeyStoreMu.Lock()
	store := unixKeyStore
	if old, ok := masterKeyCache[cacheKey]; ok {
		zeroBytes(old)
		delete(masterKeyCache, cacheKey)
	}
	unixKeyStoreMu.Unlock()
	if store != nil {
		_ = store.deleteKey(dataDir)
	}
}
