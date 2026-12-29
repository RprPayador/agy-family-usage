//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const winINetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func defaultHostsPath() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

func readSystemWinINetProxy() (winINetProxyConfig, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, winINetSettingsKey, registry.QUERY_VALUE)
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
