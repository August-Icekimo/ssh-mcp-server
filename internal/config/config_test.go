package config

import (
	"os"
	"testing"
)

func TestConfigPatch(t *testing.T) {
	tmpFile := "test_config.json"
	defer os.Remove(tmpFile)

	initialCfg := &Config{
		Transport: "stdio",
		Nodes: []Node{
			{ID: "node1", Host: "localhost"},
		},
		path: tmpFile,
	}

	err := initialCfg.Save()
	if err != nil {
		t.Fatalf("Failed to save initial config: %v", err)
	}

	// Valid patch
	patchJSON := []byte(`[
		{"op": "replace", "path": "/transport", "value": "http"},
		{"op": "add", "path": "/nodes/-", "value": {"id": "node2", "host": "remotehost"}}
	]`)

	err = initialCfg.Patch(patchJSON)
	if err != nil {
		t.Fatalf("Failed to patch config: %v", err)
	}

	if initialCfg.Transport != "http" {
		t.Errorf("Expected transport to be http, got %s", initialCfg.Transport)
	}

	if len(initialCfg.Nodes) != 2 {
		t.Errorf("Expected 2 nodes, got %d", len(initialCfg.Nodes))
	}

	// Forbidden patch
	forbiddenPatch := []byte(`[
		{"op": "replace", "path": "/admin_passphrase_hash", "value": "newhash"}
	]`)
	err = initialCfg.Patch(forbiddenPatch)
	if err == nil {
		t.Fatal("Expected error when patching admin_passphrase_hash, but got none")
	}

	// Invalid regex patch
	invalidRegexPatch := []byte(`[
		{"op": "add", "path": "/policies", "value": [{"node": "node1", "command_regex": "[", "action": "trust-to-go"}]}
	]`)
	err = initialCfg.Patch(invalidRegexPatch)
	if err == nil {
		t.Fatal("Expected error when patching with invalid regex, but got none")
	}
}

func TestDuplicateNodeID(t *testing.T) {
	cfg := &Config{
		Nodes: []Node{
			{ID: "node1", Host: "h1"},
			{ID: "node1", Host: "h2"},
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Expected error for duplicate node IDs, but got none")
	}
}
