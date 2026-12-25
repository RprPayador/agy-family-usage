//go:build !windows

package main

func defaultHostsPath() string {
	return "/etc/hosts"
}

func readSystemWinINetProxy() (winINetProxyConfig, error) {
	return winINetProxyConfig{}, nil
}
