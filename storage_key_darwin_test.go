//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDarwinKeyStoreUsesStdinAndTrustedSecurityACL(t *testing.T) {
	defer setUnixKeyStore(newPlatformKeyStore())()

	origRunner := darwinSecurityRunner
	t.Cleanup(func() { darwinSecurityRunner = origRunner })

	var stored string
	var sawInteractiveAdd bool
	var sawDelete bool

	darwinSecurityRunner = func(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, int, error) {
		if len(args) == 1 && args[0] == "-i" {
			line := strings.TrimSpace(string(stdin))
			if !strings.HasPrefix(line, "add-generic-password ") {
				t.Errorf("unexpected security -i command: %q", line)
			}
			if !strings.Contains(line, "-T /usr/bin/security") {
				t.Errorf("expected -T /usr/bin/security ACL flag in %q", line)
			}
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "-w" {
					stored = fields[i+1]
				}
			}
			if len(stored) != masterKeySize*2 {
				t.Errorf("expected 64-char hex key via stdin, got len=%d", len(stored))
			}
			sawInteractiveAdd = true
			return nil, nil, 0, nil
		}
		if len(args) > 0 && args[0] == "find-generic-password" {
			if stored == "" {
				return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), 44, errors.New("exit 44")
			}
			return []byte(stored + "\n"), nil, 0, nil
		}
		if len(args) > 0 && args[0] == "delete-generic-password" {
			stored = ""
			sawDelete = true
			return nil, nil, 0, nil
		}
		return nil, nil, 1, errors.New("unexpected security call")
	}

	dirs := paths{data: t.TempDir()}
	want := sampleMembership("tok-darwin-keychain")
	if err := dirs.save(authorizationFile, want); err != nil {
		t.Fatalf("darwin save failed: %v", err)
	}
	if !sawInteractiveAdd {
		t.Fatalf("expected security -i interactive add")
	}

	resetMasterKeyCache()
	var got membership
	if err := dirs.load(authorizationFile, &got); err != nil || got != want {
		t.Fatalf("darwin load failed: %+v, err=%v", got, err)
	}

	dirs.stop("off")
	if !sawDelete || stored != "" {
		t.Fatalf("expected stop() to delete darwin Keychain key")
	}
	_ = bytes.Equal(nil, nil)
}
