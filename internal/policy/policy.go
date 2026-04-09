package policy

import (
	"regexp"

	"mcp-ssh-gateway/internal/config"
)

type Engine struct {
	config *config.Config
}

func NewEngine(cfg *config.Config) *Engine {
	return &Engine{config: cfg}
}

func (e *Engine) Evaluate(nodeID, command string) (config.PolicyMode, string) {
	policies := e.config.GetPolicies()
	defaultPolicy := e.config.GetDefaultPolicy()

	// Check for matching rules in 'mix' mode or as overrides
	for _, rule := range policies {
		if rule.Node != "" && rule.Node != nodeID {
			continue
		}

		matched, err := regexp.MatchString(rule.CommandRegex, command)
		if err == nil && matched {
			return rule.Action, "matched rule: " + rule.CommandRegex
		}
	}

	return defaultPolicy, "default policy"
}
