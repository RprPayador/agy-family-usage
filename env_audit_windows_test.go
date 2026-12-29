//go:build windows

package main

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestDefaultHostsPathIgnoresTamperedSystemRoot(t *testing.T) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("windows.GetSystemDirectory() failed: %v", err)
	}
	fakeRoot := t.TempDir()
	t.Setenv("SystemRoot", fakeRoot)

	got := defaultHostsPath()
	want := filepath.Join(sysDir, "drivers", "etc", "hosts")
	if !strings.EqualFold(got, want) {
		t.Fatalf("defaultHostsPath() = %q, want %q (SystemRoot=%q)", got, want, fakeRoot)
	}
	if strings.Contains(strings.ToLower(got), strings.ToLower(fakeRoot)) {
		t.Fatalf("defaultHostsPath() unexpectedly used tampered SystemRoot %q: got %q", fakeRoot, got)
	}
}

func TestDefaultHostsPathFallsBackOnSystemDirectoryError(t *testing.T) {
	prev := systemDirectoryFunc
	t.Cleanup(func() { systemDirectoryFunc = prev })

	systemDirectoryFunc = func() (string, error) {
		return "", errors.New("simulated GetSystemDirectory failure")
	}
	if got := defaultHostsPath(); got != fallbackWindowsHostsPath {
		t.Fatalf("defaultHostsPath() on error = %q, want %q", got, fallbackWindowsHostsPath)
	}

	systemDirectoryFunc = func() (string, error) {
		return "   ", nil
	}
	if got := defaultHostsPath(); got != fallbackWindowsHostsPath {
		t.Fatalf("defaultHostsPath() on blank dir = %q, want %q", got, fallbackWindowsHostsPath)
	}
}

func TestReadSystemWinINetProxyMachineAndUserPolicies(t *testing.T) {
	const machineSecret = "MachineProxyPass12345"
	const userSecret = "UserProxyPass67890"

	hklmCfg := winINetProxyConfig{
		ProxyEnable:   true,
		ProxyServer:   "http=corp:" + machineSecret + "@hklm-proxy.internal:8080;https=hklm-proxy.internal:8443",
		AutoConfigURL: "http://pacuser:" + machineSecret + "@pac.internal/proxy.pac",
	}
	hkcuCfg := winINetProxyConfig{
		ProxyEnable: true,
		ProxyServer: "http=user:" + userSecret + "@hkcu-proxy.local:7890",
	}

	stubReaders := func(t *testing.T, perUser uint64, policyOK bool) *[]registry.Key {
		t.Helper()
		prevPolicy := winINetPerUserPolicyReader
		prevKey := winINetKeyReader
		var queried []registry.Key
		winINetPerUserPolicyReader = func() (uint64, bool) {
			return perUser, policyOK
		}
		winINetKeyReader = func(root registry.Key) (winINetProxyConfig, error) {
			queried = append(queried, root)
			switch root {
			case registry.LOCAL_MACHINE:
				return hklmCfg, nil
			case registry.CURRENT_USER:
				return hkcuCfg, nil
			default:
				return winINetProxyConfig{}, nil
			}
		}
		t.Cleanup(func() {
			winINetPerUserPolicyReader = prevPolicy
			winINetKeyReader = prevKey
		})
		return &queried
	}

	t.Run("ProxySettingsPerUser_0_reads_HKLM_and_redacts_consistently", func(t *testing.T) {
		queried := stubReaders(t, 0, true)
		cfg, err := readSystemWinINetProxy()
		if err != nil {
			t.Fatalf("readSystemWinINetProxy() err = %v", err)
		}
		if !slices.Equal(*queried, []registry.Key{registry.LOCAL_MACHINE}) {
			t.Fatalf("queried registry roots = %v, want [LOCAL_MACHINE]", *queried)
		}
		res := auditEnvironment(envAuditInput{WinINet: cfg})
		if res.Blocked {
			t.Fatalf("expected WinINET proxy to be non-blocking, got %+v", res)
		}
		if !res.WinINetProxy {
			t.Fatalf("expected WinINetProxy=true for HKLM config, got %+v", res)
		}
		wantHost := "http=hklm-proxy.internal:8080;https=hklm-proxy.internal:8443;pac=http://pac.internal"
		if res.WinINetProxyHost != wantHost {
			t.Fatalf("WinINetProxyHost = %q, want %q", res.WinINetProxyHost, wantHost)
		}
		if strings.Contains(res.WinINetProxyHost, machineSecret) || strings.Contains(res.WinINetProxyHost, "corp:") {
			t.Fatalf("HKLM WinINetProxyHost leaked credentials: %q", res.WinINetProxyHost)
		}
		if got := sanitizePolicyAudit(res.diagnosticSummary()); !slices.Equal(got, []string{"wininet-proxy"}) {
			t.Fatalf("sanitizePolicyAudit() = %v, want [wininet-proxy]", got)
		}
	})

	t.Run("ProxySettingsPerUser_1_reads_HKCU_and_redacts_consistently", func(t *testing.T) {
		queried := stubReaders(t, 1, true)
		cfg, err := readSystemWinINetProxy()
		if err != nil {
			t.Fatalf("readSystemWinINetProxy() err = %v", err)
		}
		if !slices.Equal(*queried, []registry.Key{registry.CURRENT_USER}) {
			t.Fatalf("queried registry roots = %v, want [CURRENT_USER]", *queried)
		}
		res := auditEnvironment(envAuditInput{WinINet: cfg})
		if !res.WinINetProxy || res.WinINetProxyHost != "http=hkcu-proxy.local:7890" {
			t.Fatalf("unexpected HKCU audit result: %+v", res)
		}
		if strings.Contains(res.WinINetProxyHost, userSecret) {
			t.Fatalf("HKCU WinINetProxyHost leaked credentials: %q", res.WinINetProxyHost)
		}
		if got := sanitizePolicyAudit(res.diagnosticSummary()); !slices.Equal(got, []string{"wininet-proxy"}) {
			t.Fatalf("sanitizePolicyAudit() = %v, want [wininet-proxy]", got)
		}
	})

	t.Run("ProxySettingsPerUser_absent_defaults_to_HKCU", func(t *testing.T) {
		queried := stubReaders(t, 0, false)
		cfg, err := readSystemWinINetProxy()
		if err != nil {
			t.Fatalf("readSystemWinINetProxy() err = %v", err)
		}
		if !slices.Equal(*queried, []registry.Key{registry.CURRENT_USER}) {
			t.Fatalf("queried registry roots = %v, want [CURRENT_USER]", *queried)
		}
		if cfg != hkcuCfg {
			t.Fatalf("cfg = %+v, want %+v", cfg, hkcuCfg)
		}
	})
}
