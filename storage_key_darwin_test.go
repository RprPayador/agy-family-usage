//go:build darwin

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func extractFlagValue(fields []string, flag string) string {
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == flag {
			return fields[i+1]
		}
	}
	return ""
}

func TestDarwinKeyStoreUsesStdinAndTrustedSecurityACL(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()

	origRunner := darwinSecurityRunner
	t.Cleanup(func() { darwinSecurityRunner = origRunner })

	var mu sync.Mutex
	stored := map[string]string{}
	var sawInteractiveAdd bool
	var sawDelete bool

	darwinSecurityRunner = func(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(args) == 1 && args[0] == "-i" {
			line := strings.TrimSpace(string(stdin))
			if !strings.HasPrefix(line, "add-generic-password ") {
				t.Errorf("unexpected security -i command: %q", line)
			}
			if !strings.Contains(line, "-T /usr/bin/security") {
				t.Errorf("expected -T /usr/bin/security ACL flag in %q", line)
			}
			fields := strings.Fields(line)
			account := extractFlagValue(fields, "-a")
			secret := extractFlagValue(fields, "-w")
			if len(secret) != masterKeySize*2 {
				t.Errorf("expected 64-char hex key via stdin, got len=%d", len(secret))
			}
			if _, exists := stored[account]; exists {
				return nil, []byte("The specified item already exists in the keychain."), 45, errors.New("exit 45")
			}
			stored[account] = secret
			sawInteractiveAdd = true
			return nil, nil, 0, nil
		}
		if len(args) > 0 && args[0] == "find-generic-password" {
			account := extractFlagValue(args, "-a")
			val, ok := stored[account]
			if !ok {
				return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), 44, errors.New("exit 44")
			}
			return []byte(val + "\n"), nil, 0, nil
		}
		if len(args) > 0 && args[0] == "delete-generic-password" {
			account := extractFlagValue(args, "-a")
			delete(stored, account)
			sawDelete = true
			return nil, nil, 0, nil
		}
		return nil, nil, 1, errors.New("unexpected security call")
	}

	dirsA := paths{data: filepath.Join(t.TempDir(), "inst-a")}
	dirsB := paths{data: filepath.Join(t.TempDir(), "inst-b")}
	wantA := sampleMembership("tok-darwin-keychain-a")
	wantB := sampleMembership("tok-darwin-keychain-b")
	if err := dirsA.save(authorizationFile, wantA); err != nil {
		t.Fatalf("darwin save A failed: %v", err)
	}
	if err := dirsB.save(authorizationFile, wantB); err != nil {
		t.Fatalf("darwin save B failed: %v", err)
	}
	if !sawInteractiveAdd {
		t.Fatalf("expected security -i interactive add")
	}
	if storageKeyAccount(dirsA.data) == storageKeyAccount(dirsB.data) {
		t.Fatalf("expected distinct Keychain accounts for different dataDirs")
	}

	resetMasterKeyCache()
	var gotA membership
	if err := dirsA.load(authorizationFile, &gotA); err != nil || gotA != wantA {
		t.Fatalf("darwin load A failed: %+v, err=%v", gotA, err)
	}

	// Stopping instance A must delete A's key without affecting instance B.
	dirsA.stop("off")
	if !sawDelete {
		t.Fatalf("expected stop() to delete darwin Keychain key for instance A")
	}
	resetMasterKeyCache()
	var gotB membership
	if err := dirsB.load(authorizationFile, &gotB); err != nil || gotB != wantB {
		t.Fatalf("darwin load B failed after A stop(): %+v, err=%v", gotB, err)
	}
}
