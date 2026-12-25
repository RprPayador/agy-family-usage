package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestReadIdentitySlots(t *testing.T) {
	t.Run("flag_exists_prefers_unified", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		var order []string
		got := readIdentitySlots(flagPath, os.Stat, func(target string) string {
			order = append(order, target)
			switch target {
			case windowsUnifiedTarget:
				return "unified@example.invalid"
			case windowsLegacyTarget:
				return "legacy@example.invalid"
			default:
				return ""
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
		got := readIdentitySlots(flagPath, os.Stat, func(target string) string {
			order = append(order, target)
			switch target {
			case windowsUnifiedTarget:
				return "stale-unified@example.invalid"
			case windowsLegacyTarget:
				return "legacy@example.invalid"
			default:
				return ""
			}
		})
		if got != "legacy@example.invalid" {
			t.Fatalf("got %q, want legacy@example.invalid", got)
		}
		if len(order) != 1 || order[0] != windowsLegacyTarget {
			t.Fatalf("unexpected lookup order %v", order)
		}
	})

	t.Run("preferred_slot_empty_falls_back_to_secondary", func(t *testing.T) {
		dir := t.TempDir()
		flagPath := filepath.Join(dir, "antigravity-unified-session")

		// Flag absent, legacy empty -> falls back to unified.
		var legacyFirstOrder []string
		got := readIdentitySlots(flagPath, os.Stat, func(target string) string {
			legacyFirstOrder = append(legacyFirstOrder, target)
			if target == windowsUnifiedTarget {
				return "unified-fallback@example.invalid"
			}
			return ""
		})
		if got != "unified-fallback@example.invalid" {
			t.Fatalf("flag absent fallback got %q, want unified-fallback@example.invalid", got)
		}
		if len(legacyFirstOrder) != 2 || legacyFirstOrder[0] != windowsLegacyTarget || legacyFirstOrder[1] != windowsUnifiedTarget {
			t.Fatalf("unexpected legacy-first fallback order %v", legacyFirstOrder)
		}

		// Flag exists, unified empty -> falls back to legacy.
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		var unifiedFirstOrder []string
		got = readIdentitySlots(flagPath, os.Stat, func(target string) string {
			unifiedFirstOrder = append(unifiedFirstOrder, target)
			if target == windowsLegacyTarget {
				return "legacy-fallback@example.invalid"
			}
			return ""
		})
		if got != "legacy-fallback@example.invalid" {
			t.Fatalf("flag exists fallback got %q, want legacy-fallback@example.invalid", got)
		}
		if len(unifiedFirstOrder) != 2 || unifiedFirstOrder[0] != windowsUnifiedTarget || unifiedFirstOrder[1] != windowsLegacyTarget {
			t.Fatalf("unexpected unified-first fallback order %v", unifiedFirstOrder)
		}
	})

	t.Run("non_not_exist_stat_error_fails_closed", func(t *testing.T) {
		calledRead := false
		got := readIdentitySlots("C:\\Users\\tester\\.gemini\\antigravity-unified-session", func(string) (os.FileInfo, error) {
			return nil, errors.Join(fs.ErrPermission, errors.New("access denied"))
		}, func(string) string {
			calledRead = true
			return "should-not-read@example.invalid"
		})
		if got != "" {
			t.Fatalf("expected fail-closed empty string on stat error, got %q", got)
		}
		if calledRead {
			t.Fatal("expected credential reader not to be called on stat error")
		}
	})
}
