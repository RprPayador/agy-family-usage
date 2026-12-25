//go:build darwin || linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type memoryKeyStore struct {
	mu          sync.Mutex
	keys        map[string][]byte
	loadCalls   int
	createCalls int
	deleteCalls int
}

func newMemoryKeyStore() *memoryKeyStore {
	return &memoryKeyStore{keys: make(map[string][]byte)}
}

func (m *memoryKeyStore) loadKey(dataDir string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadCalls++
	k, ok := m.keys[filepath.Clean(dataDir)]
	if !ok {
		return nil, errKeyNotFound
	}
	return bytes.Clone(k), nil
}

func (m *memoryKeyStore) createKey(dataDir string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	ck := filepath.Clean(dataDir)
	if _, exists := m.keys[ck]; exists {
		return nil, errKeyExists
	}
	key, err := generateRandomKey()
	if err != nil {
		return nil, err
	}
	m.keys[ck] = bytes.Clone(key)
	return key, nil
}

func (m *memoryKeyStore) deleteKey(dataDir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteCalls++
	ck := filepath.Clean(dataDir)
	if k, ok := m.keys[ck]; ok {
		zeroBytes(k)
		delete(m.keys, ck)
	}
	return nil
}

func TestMain(m *testing.M) {
	restore := setUnixKeyStore(newMemoryKeyStore())
	code := m.Run()
	restore()
	os.Exit(code)
}
