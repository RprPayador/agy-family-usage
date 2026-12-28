package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestCredentialJSON(t *testing.T, email, method, project, refresh, idTokenEmail string) []byte {
	t.Helper()
	var idToken string
	if idTokenEmail != "" {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		claims, err := json.Marshal(map[string]string{"email": idTokenEmail})
		if err != nil {
			t.Fatal(err)
		}
		payload := base64.RawURLEncoding.EncodeToString(claims)
		idToken = header + "." + payload + ".sig"
	}
	doc := map[string]any{
		"id_token_email": email,
		"id_token":       idToken,
		"auth_method":    method,
		"quota_project":  project,
		"token": map[string]string{
			"refresh_token": refresh,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestResolveIdentityFailClosed(t *testing.T) {
	const (
		unifiedTarget = "antigravity-unified"
		legacyTarget  = "antigravity"
	)
	validRaw := makeTestCredentialJSON(t, "member@example.invalid", "consumer", "", "fake-refresh-token", "member@example.invalid")

	t.Run("home_dir_error_fails_closed", func(t *testing.T) {
		calledStat := false
		calledRead := false
		got := resolveIdentity(
			unifiedTarget,
			legacyTarget,
			func() (string, error) { return "", errors.New("no home") },
			func(string) (os.FileInfo, error) {
				calledStat = true
				return nil, nil
			},
			func(string) ([]byte, error) {
				calledRead = true
				return validRaw, nil
			},
		)
		if got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
		if calledStat || calledRead {
			t.Fatalf("expected neither stat (%v) nor read (%v) to be called", calledStat, calledRead)
		}
	})

	t.Run("empty_home_dir_fails_closed", func(t *testing.T) {
		calledStat := false
		calledRead := false
		got := resolveIdentity(
			unifiedTarget,
			legacyTarget,
			func() (string, error) { return "", nil },
			func(string) (os.FileInfo, error) {
				calledStat = true
				return nil, nil
			},
			func(string) ([]byte, error) {
				calledRead = true
				return validRaw, nil
			},
		)
		if got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
		if calledStat || calledRead {
			t.Fatalf("expected neither stat (%v) nor read (%v) to be called", calledStat, calledRead)
		}
	})

	t.Run("non_not_exist_stat_error_fails_closed", func(t *testing.T) {
		home := t.TempDir()
		wantFlag := filepath.Join(home, ".gemini", "antigravity-unified-session")
		var gotFlag string
		calledRead := false
		got := resolveIdentity(
			unifiedTarget,
			legacyTarget,
			func() (string, error) { return home, nil },
			func(path string) (os.FileInfo, error) {
				gotFlag = path
				return nil, errors.Join(fs.ErrPermission, errors.New("access denied"))
			},
			func(string) ([]byte, error) {
				calledRead = true
				return validRaw, nil
			},
		)
		if gotFlag != wantFlag {
			t.Fatalf("stat path = %q, want %q", gotFlag, wantFlag)
		}
		if got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
		if calledRead {
			t.Fatal("expected reader not to be called on non-ErrNotExist stat error")
		}
	})
}

func TestReadIdentitySlotsStrictFallback(t *testing.T) {
	const (
		unifiedTarget = "antigravity-unified"
		legacyTarget  = "antigravity"
	)
	unifiedCred := makeTestCredentialJSON(t, "unified@example.invalid", "consumer", "", "fake-refresh-u", "unified@example.invalid")
	legacyCred := makeTestCredentialJSON(t, "legacy@example.invalid", "consumer", "", "fake-refresh-l", "legacy@example.invalid")

	t.Run("flag_exists_prefers_unified_and_falls_back_only_on_not_found", func(t *testing.T) {
		flagPath := filepath.Join(t.TempDir(), "antigravity-unified-session")
		if err := os.WriteFile(flagPath, nil, 0600); err != nil {
			t.Fatal(err)
		}

		// Both exist -> returns unified without reading legacy.
		var order []string
		got := readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == unifiedTarget {
				return unifiedCred, nil
			}
			return legacyCred, nil
		})
		if got != "unified@example.invalid" {
			t.Fatalf("got %q, want unified@example.invalid", got)
		}
		if len(order) != 1 || order[0] != unifiedTarget {
			t.Fatalf("unexpected lookup order %v", order)
		}

		// Primary missing (errIdentitySlotNotFound) -> falls back to legacy.
		order = nil
		got = readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == unifiedTarget {
				return nil, errIdentitySlotNotFound
			}
			return legacyCred, nil
		})
		if got != "legacy@example.invalid" {
			t.Fatalf("got %q, want legacy@example.invalid", got)
		}
		if len(order) != 2 || order[0] != unifiedTarget || order[1] != legacyTarget {
			t.Fatalf("unexpected fallback order %v", order)
		}
	})

	t.Run("flag_absent_prefers_legacy_and_falls_back_only_on_not_found", func(t *testing.T) {
		flagPath := filepath.Join(t.TempDir(), "antigravity-unified-session")

		// Both exist -> returns legacy without reading stale unified.
		var order []string
		got := readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == legacyTarget {
				return legacyCred, nil
			}
			return unifiedCred, nil
		})
		if got != "legacy@example.invalid" {
			t.Fatalf("got %q, want legacy@example.invalid", got)
		}
		if len(order) != 1 || order[0] != legacyTarget {
			t.Fatalf("unexpected lookup order %v", order)
		}

		// Primary missing (errIdentitySlotNotFound) -> falls back to unified.
		order = nil
		got = readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
			order = append(order, target)
			if target == legacyTarget {
				return nil, errIdentitySlotNotFound
			}
			return unifiedCred, nil
		})
		if got != "unified@example.invalid" {
			t.Fatalf("got %q, want unified@example.invalid", got)
		}
		if len(order) != 2 || order[0] != legacyTarget || order[1] != unifiedTarget {
			t.Fatalf("unexpected fallback order %v", order)
		}
	})

	t.Run("primary_read_error_blocks_secondary_fallback", func(t *testing.T) {
		for _, flagExists := range []bool{true, false} {
			flagPath := filepath.Join(t.TempDir(), "antigravity-unified-session")
			wantPrimary := legacyTarget
			secondaryCred := unifiedCred
			if flagExists {
				if err := os.WriteFile(flagPath, nil, 0600); err != nil {
					t.Fatal(err)
				}
				wantPrimary = unifiedTarget
				secondaryCred = legacyCred
			}

			var order []string
			got := readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
				order = append(order, target)
				if target == wantPrimary {
					return nil, errIdentitySlotRead
				}
				return secondaryCred, nil
			})
			if got != "" {
				t.Fatalf("flagExists=%v: got %q, want empty string", flagExists, got)
			}
			if len(order) != 1 || order[0] != wantPrimary {
				t.Fatalf("flagExists=%v: unexpected lookup order %v (must not read secondary)", flagExists, order)
			}
		}
	})

	t.Run("primary_rejected_or_invalid_credential_blocks_secondary_fallback", func(t *testing.T) {
		cases := []struct {
			name string
			raw  []byte
		}{
			{
				name: "non_consumer_auth_method",
				raw:  makeTestCredentialJSON(t, "corp@example.invalid", "enterprise", "", "fake-refresh", "corp@example.invalid"),
			},
			{
				name: "non_empty_quota_project",
				raw:  makeTestCredentialJSON(t, "proj@example.invalid", "consumer", "my-gcp-project", "fake-refresh", "proj@example.invalid"),
			},
			{
				name: "missing_refresh_token",
				raw:  makeTestCredentialJSON(t, "norefresh@example.invalid", "consumer", "", "", "norefresh@example.invalid"),
			},
			{
				name: "mismatched_id_token_email",
				raw:  makeTestCredentialJSON(t, "first@example.invalid", "consumer", "", "fake-refresh", "other@example.invalid"),
			},
			{
				name: "empty_record",
				raw:  []byte{},
			},
			{
				name: "malformed_json",
				raw:  []byte("{not-json"),
			},
		}

		for _, flagExists := range []bool{true, false} {
			for _, tc := range cases {
				flagPath := filepath.Join(t.TempDir(), "antigravity-unified-session")
				wantPrimary := legacyTarget
				secondaryCred := unifiedCred
				if flagExists {
					if err := os.WriteFile(flagPath, nil, 0600); err != nil {
						t.Fatal(err)
					}
					wantPrimary = unifiedTarget
					secondaryCred = legacyCred
				}

				var order []string
				got := readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
					order = append(order, target)
					if target == wantPrimary {
						return tc.raw, nil
					}
					return secondaryCred, nil
				})
				if got != "" {
					t.Fatalf("flagExists=%v case=%s: got %q, want empty string", flagExists, tc.name, got)
				}
				if len(order) != 1 || order[0] != wantPrimary {
					t.Fatalf("flagExists=%v case=%s: unexpected lookup order %v (must not fall back to secondary)", flagExists, tc.name, order)
				}
			}
		}
	})

	t.Run("both_slots_missing_or_secondary_fails_returns_empty", func(t *testing.T) {
		flagPath := filepath.Join(t.TempDir(), "antigravity-unified-session")
		got := readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(string) ([]byte, error) {
			return nil, errIdentitySlotNotFound
		})
		if got != "" {
			t.Fatalf("both missing: got %q, want empty string", got)
		}

		got = readIdentitySlots(flagPath, unifiedTarget, legacyTarget, os.Stat, func(target string) ([]byte, error) {
			if target == legacyTarget {
				return nil, errIdentitySlotNotFound
			}
			return nil, errIdentitySlotRead
		})
		if got != "" {
			t.Fatalf("secondary read error: got %q, want empty string", got)
		}
	})
}

func TestIdentitySlotHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_IDENTITY_HELPER_PROCESS") != "1" {
		return
	}
	if os.Getenv("IDENTITY_HELPER_SLEEP") == "1" {
		time.Sleep(5 * time.Second)
		os.Exit(0)
	}
	if sizeStr := os.Getenv("IDENTITY_HELPER_WRITE_BYTES"); sizeStr != "" {
		n, err := strconv.Atoi(sizeStr)
		if err != nil {
			os.Exit(2)
		}
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("a"), n))
		os.Exit(0)
	}
	code, err := strconv.Atoi(os.Getenv("IDENTITY_HELPER_EXIT"))
	if err != nil {
		os.Exit(2)
	}
	os.Exit(code)
}

func TestClassifyDarwinSecurityError(t *testing.T) {
	runHelper := func(ctx context.Context, extraEnv ...string) error {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestIdentitySlotHelperProcess")
		cmd.Env = append(os.Environ(), append([]string{"GO_WANT_IDENTITY_HELPER_PROCESS=1"}, extraEnv...)...)
		return cmd.Run()
	}

	t.Run("exit_44_maps_to_not_found", func(t *testing.T) {
		err := runHelper(t.Context(), "IDENTITY_HELPER_EXIT=44")
		if got := classifyDarwinSecurityError(t.Context(), err); !errors.Is(got, errIdentitySlotNotFound) {
			t.Fatalf("exit 44 classified as %v, want errIdentitySlotNotFound", got)
		}
	})

	for _, code := range []int{1, 51, 128} {
		code := code
		t.Run("exit_"+strconv.Itoa(code)+"_blocks_fallback", func(t *testing.T) {
			err := runHelper(t.Context(), "IDENTITY_HELPER_EXIT="+strconv.Itoa(code))
			got := classifyDarwinSecurityError(t.Context(), err)
			if errors.Is(got, errIdentitySlotNotFound) || !errors.Is(got, errIdentitySlotRead) {
				t.Fatalf("exit %d classified as %v, want errIdentitySlotRead", code, got)
			}
		})
	}

	t.Run("timeout_blocks_fallback", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		err := runHelper(ctx, "IDENTITY_HELPER_SLEEP=1")
		got := classifyDarwinSecurityError(ctx, err)
		if errors.Is(got, errIdentitySlotNotFound) || !errors.Is(got, errIdentitySlotRead) {
			t.Fatalf("timeout classified as %v, want errIdentitySlotRead", got)
		}
	})

	t.Run("oversized_output_blocks_fallback", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=TestIdentitySlotHelperProcess")
		cmd.Env = append(os.Environ(),
			"GO_WANT_IDENTITY_HELPER_PROCESS=1",
			"IDENTITY_HELPER_WRITE_BYTES="+strconv.Itoa(maxIdentityBytes+1024),
		)
		var out bytes.Buffer
		cmd.Stdout = &limitedWriter{buffer: &out, limit: maxIdentityBytes}
		err := cmd.Run()
		if err == nil {
			t.Fatal("expected oversized output to fail limitedWriter")
		}
		got := classifyDarwinSecurityError(t.Context(), err)
		if errors.Is(got, errIdentitySlotNotFound) || !errors.Is(got, errIdentitySlotRead) {
			t.Fatalf("oversized output classified as %v, want errIdentitySlotRead", got)
		}
	})

	t.Run("nil_error_returns_nil", func(t *testing.T) {
		if got := classifyDarwinSecurityError(t.Context(), nil); got != nil {
			t.Fatalf("nil error classified as %v, want nil", got)
		}
	})
}

func TestQuotaWithTimeoutErrRejectsRejectedPrimarySlotInsteadOfFallback(t *testing.T) {
	const (
		memberEmail   = "member-a@example.invalid"
		unifiedTarget = "antigravity-unified"
		legacyTarget  = "antigravity"
	)

	home := t.TempDir()
	flagDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(flagDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flagDir, "antigravity-unified-session"), nil, 0600); err != nil {
		t.Fatal(err)
	}

	dirs := paths{
		home:    home,
		roaming: filepath.Join(home, "roaming"),
		local:   filepath.Join(home, "local"),
		data:    filepath.Join(home, "data"),
	}
	member := membership{
		Server: "https://example.invalid",
	}

	secondaryMemberCred := makeTestCredentialJSON(t, memberEmail, "consumer", "", "fake-refresh-member", memberEmail)

	cases := []struct {
		name       string
		primaryRaw []byte
	}{
		{
			name:       "non_consumer_primary",
			primaryRaw: makeTestCredentialJSON(t, "enterprise@example.invalid", "enterprise", "", "fake-refresh-corp", "enterprise@example.invalid"),
		},
		{
			name:       "empty_primary",
			primaryRaw: []byte{},
		},
		{
			name:       "malformed_json_primary",
			primaryRaw: []byte("{broken"),
		},
	}

	prevIdentity := identitySource
	prevUsageErr := usageSourceErr
	t.Cleanup(func() {
		identitySource = prevIdentity
		usageSourceErr = prevUsageErr
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var fetchCalls atomic.Int32
			usageSourceErr = func(context.Context, paths) ([]byte, error) {
				fetchCalls.Add(1)
				return []byte(`{}`), nil
			}
			identitySource = func() string {
				return resolveIdentity(
					unifiedTarget,
					legacyTarget,
					func() (string, error) { return home, nil },
					os.Stat,
					func(target string) ([]byte, error) {
						if target == unifiedTarget {
							return tc.primaryRaw, nil
						}
						return secondaryMemberCred, nil
					},
				)
			}

			if gotLogin := dirs.login(); gotLogin != "" {
				t.Fatalf("dirs.login() = %q, want empty string", gotLogin)
			}
			if gotQuota, err := dirs.quotaWithTimeoutErr(t.Context(), member, memberEmail, 2*time.Second); !errors.Is(err, identityMissing) || gotQuota.Raw != "" {
				t.Fatalf("quotaWithTimeoutErr() = (%+v, %v), want (empty, identityMissing)", gotQuota, err)
			}
			if calls := fetchCalls.Load(); calls != 0 {
				t.Fatalf("expected 0 CLI calls when primary slot is rejected, got %d", calls)
			}
		})
	}
}
