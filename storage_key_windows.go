//go:build windows

package main

// clearStorageKey is a no-op on Windows because DPAPI binds protection to the
// current Windows user credential without a separate managed master key.
func (dirs paths) clearStorageKey() {}
