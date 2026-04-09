package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	jsonpatch "github.com/evanphx/json-patch/v5"
)

type PolicyMode string

const (
	PolicyAlwaysAsk   PolicyMode = "always-ask"
	PolicyTrustToGo   PolicyMode = "trust-to-go"
	PolicyMix         PolicyMode = "mix"
)

type PolicyRule struct {
	Node         string `json:"node"`
	CommandRegex string `json:"command_regex"`
	Action       PolicyMode `json:"action"`
}

type Node struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	KeyID    string `json:"key_id"`
}

type Config struct {
	Transport           string       `json:"transport"`
	HTTPPort            int          `json:"http_port"`
	KeystorePath        string       `json:"keystore_path"`
	AuditLogPath        string       `json:"audit_log_path"`
	DefaultPolicy       PolicyMode   `json:"default_policy"`
	Policies            []PolicyRule `json:"policies"`
	Nodes               []Node       `json:"nodes"`
	AdminPassphraseHash string       `json:"admin_passphrase_hash"`

	mu sync.RWMutex `json:"-"`
	path string `json:"-"`
}

func GetDefaultConfigDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "mcp-ssh-gateway")
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	cfg.path = path
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	nodeIDs := make(map[string]bool)
	for _, node := range c.Nodes {
		if nodeIDs[node.ID] {
			return fmt.Errorf("duplicate node ID: %s", node.ID)
		}
		nodeIDs[node.ID] = true
	}

	for i, rule := range c.Policies {
		if _, err := regexp.Compile(rule.CommandRegex); err != nil {
			return fmt.Errorf("malformed regex in policy rule %d: %w", i, err)
		}
	}
	return nil
}

func (c *Config) Save() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.saveLocked()
}

func (c *Config) saveLocked() error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	tmpFile := c.path + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0600); err != nil {
		return err
	}

	return os.Rename(tmpFile, c.path)
}

func (c *Config) Patch(patchJSON []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	currentJSON, err := json.Marshal(c)
	if err != nil {
		return err
	}

	patch, err := jsonpatch.DecodePatch(patchJSON)
	if err != nil {
		return fmt.Errorf("invalid json patch: %w", err)
	}

	// Check if patch attempts to modify admin_passphrase_hash
	// Simple check by looking at the patch operations
	var ops []map[string]interface{}
	if err := json.Unmarshal(patchJSON, &ops); err == nil {
		for _, op := range ops {
			if path, ok := op["path"].(string); ok && path == "/admin_passphrase_hash" {
				return fmt.Errorf("modifying admin_passphrase_hash is not allowed via update_config")
			}
		}
	}

	modifiedJSON, err := patch.Apply(currentJSON)
	if err != nil {
		return fmt.Errorf("failed to apply patch: %w", err)
	}

	var newCfg Config
	if err := json.Unmarshal(modifiedJSON, &newCfg); err != nil {
		return fmt.Errorf("patch resulted in invalid config: %w", err)
	}

	if err := newCfg.Validate(); err != nil {
		return err
	}

	// Update current config
	newCfg.mu = c.mu
	newCfg.path = c.path
	*c = newCfg

	return c.saveLocked()
}

func (c *Config) GetNodes() []Node {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Nodes
}

func (c *Config) GetDefaultPolicy() PolicyMode {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DefaultPolicy
}

func (c *Config) GetPolicies() []PolicyRule {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Policies
}
