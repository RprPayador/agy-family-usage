package main

import "testing"

func TestWindowsAgyProcessMatching(t *testing.T) {
	for _, wantTrue := range []string{
		"agy.exe",
		"AGY.EXE",
		"antigravity.exe",
		"Antigravity.exe",
		"orca.exe",
		"Orca.exe",
		"orcad.exe",
		"ORCAD.EXE",
		"acp-server.exe",
		"  acp-server.exe  ",
	} {
		if !matchWindowsAgyProcess(wantTrue) {
			t.Errorf("expected matchWindowsAgyProcess(%q) == true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"   ",
		"agy-usage.exe",
		"orca-helper.exe",
		"orca-monitor.exe",
		"python.exe",
		"agy",
		"orca",
		"orcad",
		"acp-server",
	} {
		if matchWindowsAgyProcess(wantFalse) {
			t.Errorf("expected matchWindowsAgyProcess(%q) == false", wantFalse)
		}
	}
}
