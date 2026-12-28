package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestReadIdentitySlots(t *testing.T) {
	unifiedCred := makeTestCredentialJSON(t, "unified@example.invalid", "consumer", "", "fake-refresh-u", "unified@example.invalid")
	legacyCred := makeTestCredentialJSON(t, "legacy@example.invalid", "consumer", "", "fake-refresh-l", "legacy@example.invalid")

	t.Run("flag_exists_prefers_unified", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		var order []string
		got := readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			switch target {
			case windowsUnifiedTarget:
				return unifiedCred, nil
			case windowsLegacyTarget:
				return legacyCred, nil
			default:
				return nil, errIdentitySlotNotFound
			}
		})
		if got != "unified@example.invalid" {
			t.Fatalf("got %q, want unified@example.invalid", got)
		}
		if len(order) != 1 || order[0] != windowsUnifiedTarget {
			t.Fatalf("unexpected lookup order %v", order)
		}
	})

	t.Run("flag_absent_prefers_legacy_over_stale_unified", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")
		var order []string
		got := readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			switch target {
			case windowsUnifiedTarget:
				return unifiedCred, nil
			case windowsLegacyTarget:
				return legacyCred, nil
			default:
				return nil, errIdentitySlotNotFound
			}
		})
		if got != "legacy@example.invalid" {
			t.Fatalf("got %q, want legacy@example.invalid", got)
		}
		if len(order) != 1 || order[0] != windowsLegacyTarget {
			t.Fatalf("unexpected lookup order %v", order)
		}
	})

	t.Run("preferred_slot_missing_falls_back_to_secondary", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")

		// Flag absent, legacy missing -> falls back to unified.
		var legacyFirstOrder []string
		got := readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			legacyFirstOrder = append(legacyFirstOrder, target)
			if target == windowsUnifiedTarget {
				return unifiedCred, nil
			}
			return nil, errIdentitySlotNotFound
		})
		if got != "unified@example.invalid" {
			t.Fatalf("flag absent fallback got %q, want unified@example.invalid", got)
		}
		if len(legacyFirstOrder) != 2 || legacyFirstOrder[0] != windowsLegacyTarget || legacyFirstOrder[1] != windowsUnifiedTarget {
			t.Fatalf("unexpected legacy-first fallback order %v", legacyFirstOrder)
		}

		// Flag exists, unified missing -> falls back to legacy.
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		var unifiedFirstOrder []string
		got = readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			unifiedFirstOrder = append(unifiedFirstOrder, target)
			if target == windowsLegacyTarget {
				return legacyCred, nil
			}
			return nil, errIdentitySlotNotFound
		})
		if got != "legacy@example.invalid" {
			t.Fatalf("flag exists fallback got %q, want legacy@example.invalid", got)
		}
		if len(unifiedFirstOrder) != 2 || unifiedFirstOrder[0] != windowsUnifiedTarget || unifiedFirstOrder[1] != windowsLegacyTarget {
			t.Fatalf("unexpected unified-first fallback order %v", unifiedFirstOrder)
		}
	})

	t.Run("non_not_exist_stat_error_fails_closed", func(t *testing.T) {
		calledRead := false
		got := readIdentitySlots("C:\\Users\\tester\\.gemini\\antigravity-unified-session", windowsUnifiedTarget, windowsLegacyTarget, func(string) (os.FileInfo, error) {
			return nil, errors.Join(fs.ErrPermission, errors.New("access denied"))
		}, func(string) ([]byte, error) {
			calledRead = true
			return unifiedCred, nil
		})
		if got != "" {
			t.Fatalf("expected fail-closed empty string on stat error, got %q", got)
		}
		if calledRead {
			t.Fatal("expected credential reader not to be called on stat error")
		}
	})

	t.Run("read_error_or_non_consumer_primary_blocks_fallback", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}

		var order []string
		got := readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == windowsUnifiedTarget {
				return nil, classifyWindowsCredentialError(windows.ERROR_ACCESS_DENIED)
			}
			return legacyCred, nil
		})
		if got != "" || len(order) != 1 || order[0] != windowsUnifiedTarget {
			t.Fatalf("access denied fallback: got=%q order=%v, want empty and primary-only", got, order)
		}

		nonConsumer := makeTestCredentialJSON(t, "corp@example.invalid", "enterprise", "", "fake-refresh", "corp@example.invalid")
		order = nil
		got = readIdentitySlots(flagPath, windowsUnifiedTarget, windowsLegacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == windowsUnifiedTarget {
				return nonConsumer, nil
			}
			return legacyCred, nil
		})
		if got != "" || len(order) != 1 || order[0] != windowsUnifiedTarget {
			t.Fatalf("non-consumer primary fallback: got=%q order=%v, want empty and primary-only", got, order)
		}
	})
}

func TestClassifyWindowsCredentialError(t *testing.T) {
	if got := classifyWindowsCredentialError(windows.ERROR_NOT_FOUND); !errors.Is(got, errIdentitySlotNotFound) {
		t.Fatalf("ERROR_NOT_FOUND classified as %v, want errIdentitySlotNotFound", got)
	}
	for _, err := range []error{
		windows.ERROR_ACCESS_DENIED,
		windows.ERROR_NO_SUCH_LOGON_SESSION,
		errors.New("generic failure"),
		nil,
	} {
		got := classifyWindowsCredentialError(err)
		if errors.Is(got, errIdentitySlotNotFound) || !errors.Is(got, errIdentitySlotRead) {
			t.Fatalf("error %v classified as %v, want errIdentitySlotRead", err, got)
		}
	}
}
