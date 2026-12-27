package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

func TestManifestSubcommandSchemaSelection(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "release.key")
	if err := run([]string{"init", keyPath}); err != nil {
		t.Fatalf("init key: %v", err)
	}

	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agy-usage", "hooks.json", "mcp_config.json", "plugin.json"} {
		if err := os.WriteFile(filepath.Join(stage, name), []byte("fixture-"+name), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Default signs v2.
	outDefault := filepath.Join(tmp, "manifest-default.json")
	if err := run([]string{"manifest", keyPath, "agy", "0.4.23", stage, outDefault, "darwin-arm64"}); err != nil {
		t.Fatalf("default manifest: %v", err)
	}
	var mDefault familyupdate.Manifest
	raw, err := os.ReadFile(outDefault)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mDefault); err != nil {
		t.Fatal(err)
	}
	if mDefault.Schema != familyupdate.ManifestSchemaV2 {
		t.Fatalf("default schema = %q, want %q", mDefault.Schema, familyupdate.ManifestSchemaV2)
	}

	// Explicit --schema v1 signs v1.
	outV1 := filepath.Join(tmp, "manifest-v1.json")
	if err := run([]string{"manifest", "--schema", "v1", keyPath, "agy", "0.4.22", stage, outV1, "darwin-arm64"}); err != nil {
		t.Fatalf("v1 manifest: %v", err)
	}
	var mV1 familyupdate.Manifest
	raw, err = os.ReadFile(outV1)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mV1); err != nil {
		t.Fatal(err)
	}
	if mV1.Schema != familyupdate.ManifestSchemaV1 {
		t.Fatalf("v1 schema = %q, want %q", mV1.Schema, familyupdate.ManifestSchemaV1)
	}

	// Explicit --schema=v2 signs v2.
	outV2 := filepath.Join(tmp, "manifest-v2.json")
	if err := run([]string{"manifest", "--schema=v2", keyPath, "agy", "0.4.23", stage, outV2, "darwin-amd64"}); err != nil {
		t.Fatalf("v2 manifest: %v", err)
	}
	var mV2 familyupdate.Manifest
	raw, err = os.ReadFile(outV2)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &mV2); err != nil {
		t.Fatal(err)
	}
	if mV2.Schema != familyupdate.ManifestSchemaV2 {
		t.Fatalf("v2 schema = %q, want %q", mV2.Schema, familyupdate.ManifestSchemaV2)
	}

	// Invalid schema is rejected.
	outBad := filepath.Join(tmp, "manifest-bad.json")
	if err := run([]string{"manifest", "--schema", "v99", keyPath, "agy", "0.4.23", stage, outBad, "darwin-arm64"}); err == nil {
		t.Fatal("expected error for invalid --schema v99, got nil")
	}
	if err := run([]string{"manifest", "--schema"}); err == nil || !strings.Contains(err.Error(), "--schema") {
		t.Fatalf("expected missing --schema value error, got %v", err)
	}
}
