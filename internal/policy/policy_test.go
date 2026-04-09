package policy

import (
	"testing"

	"mcp-ssh-gateway/internal/config"
)

func TestPolicyEngine(t *testing.T) {
	cfg := &config.Config{
		DefaultPolicy: config.PolicyAlwaysAsk,
		Policies: []config.PolicyRule{
			{
				Node:         "mac-mini",
				CommandRegex: "^(ls|cat|git).*",
				Action:       config.PolicyTrustToGo,
			},
			{
				CommandRegex: "rm -rf /",
				Action:       config.PolicyAlwaysAsk,
			},
		},
	}
	engine := NewEngine(cfg)

	tests := []struct {
		nodeID   string
		command  string
		expected config.PolicyMode
	}{
		{"mac-mini", "ls -la", config.PolicyTrustToGo},
		{"mac-mini", "cat file.txt", config.PolicyTrustToGo},
		{"mac-mini", "rm -rf /", config.PolicyAlwaysAsk}, // Higher priority (order of rules)
		{"other-node", "ls -la", config.PolicyAlwaysAsk}, // Fallback to default
		{"other-node", "whoami", config.PolicyAlwaysAsk}, // Fallback to default
	}

	for _, tt := range tests {
		action, _ := engine.Evaluate(tt.nodeID, tt.command)
		if action != tt.expected {
			t.Errorf("For %s on %s, expected %v, got %v", tt.command, tt.nodeID, tt.expected, action)
		}
	}
}
