//go:build windows

package main

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	winINetSettingsKey       = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	winINetPolicyKey         = `Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	fallbackWindowsHostsPath = `C:\Windows\System32\drivers\etc\hosts`
)

var (
	systemDirectoryFunc        = windows.GetSystemDirectory
	winINetPerUserPolicyReader = readWinINetPerUserPolicy
	winINetKeyReader           = readWinINetSettingsFromKey
)

func defaultHostsPath() string {
	dir, err := systemDirectoryFunc()
	if err != nil {
		return fallbackWindowsHostsPath
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fallbackWindowsHostsPath
	}
	return filepath.Join(dir, "drivers", "etc", "hosts")
}

func readWinINetPerUserPolicy() (uint64, bool) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, winINetPolicyKey, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer key.Close()
	val, _, err := key.GetIntegerValue("ProxySettingsPerUser")
	if err != nil {
		return 0, false
	}
	return val, true
}

func readWinINetSettingsFromKey(root registry.Key) (winINetProxyConfig, error) {
	key, err := registry.OpenKey(root, winINetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return winINetProxyConfig{}, nil
	}
	defer key.Close()

	var cfg winINetProxyConfig
	if enable, _, err := key.GetIntegerValue("ProxyEnable"); err == nil && enable != 0 {
		cfg.ProxyEnable = true
	}
	if server, _, err := key.GetStringValue("ProxyServer"); err == nil {
		cfg.ProxyServer = strings.TrimSpace(server)
	}
	if pac, _, err := key.GetStringValue("AutoConfigURL"); err == nil {
		cfg.AutoConfigURL = strings.TrimSpace(pac)
	}
	return cfg, nil
}

func readSystemWinINetProxy() (winINetProxyConfig, error) {
	if perUser, ok := winINetPerUserPolicyReader(); ok && perUser == 0 {
		return winINetKeyReader(registry.LOCAL_MACHINE)
	}
	return winINetKeyReader(registry.CURRENT_USER)
}
