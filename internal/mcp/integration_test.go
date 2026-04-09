package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"mcp-ssh-gateway/internal/approval"
	"mcp-ssh-gateway/internal/audit"
	"mcp-ssh-gateway/internal/config"
	"mcp-ssh-gateway/internal/keystore"
	"mcp-ssh-gateway/internal/policy"
	"mcp-ssh-gateway/internal/ssh"

	mockssh "github.com/gliderlabs/ssh"
	"github.com/mark3labs/mcp-go/mcp"
	gossh "golang.org/x/crypto/ssh"
)

func TestIntegration_FindCommand(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "mcp-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// 1. Setup Mock SSH Server
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := gossh.NewPublicKey(pub)
	privBytes, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().(*net.TCPAddr)
	s := &mockssh.Server{
		Handler: func(s mockssh.Session) {
			cmd := s.RawCommand()
			if cmd == "find . -name test.txt" {
				fmt.Fprint(s, "./test.txt")
			} else {
				fmt.Fprintf(s, "executing: %s", cmd)
			}
		},
		PublicKeyHandler: func(ctx mockssh.Context, key mockssh.PublicKey) bool {
			return mockssh.KeysEqual(key, sshPub)
		},
	}
	go s.Serve(ln)
	defer s.Close()

	// 2. Setup MCP Server Components
	ksPath := filepath.Join(tmpDir, "keystore.enc")
	auditPath := filepath.Join(tmpDir, "audit.jsonl")

	ks := keystore.New()
	ks.AddKey("test-key", pemData)
	ks.Save(ksPath, "pass")

	cfg := &config.Config{
		DefaultPolicy: config.PolicyTrustToGo,
		KeystorePath:  ksPath,
		AuditLogPath:  auditPath,
		Nodes: []config.Node{
			{ID: "test-node", Host: addr.IP.String(), Port: addr.Port, Username: "test-user", KeyID: "test-key"},
		},
	}

	logger := audit.New(auditPath)
	pool := ssh.NewSessionPool()
	engine := policy.NewEngine(cfg)
	approvalMgr := approval.NewManager()
	ms := NewMCPServer(cfg, ks, logger, pool, engine, approvalMgr)

	// 3. Test exec_command with 'find'
	ctx := context.Background()
	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "exec_command",
			Arguments: map[string]interface{}{
				"node_id": "test-node",
				"command": "find . -name test.txt",
			},
		},
	}

	result, err := ms.handleExecCommand(ctx, req, ExecCommandArgs{
		NodeID:  "test-node",
		Command: "find . -name test.txt",
	})

	if err != nil {
		t.Fatalf("handleExecCommand failed: %v", err)
	}

	// Result is ToolResultJSON
	var resMap map[string]interface{}
	json.Unmarshal([]byte(result.Content[0].(mcp.TextContent).Text), &resMap)

	if resMap["stdout"] != "./test.txt" {
		t.Errorf("Expected ./test.txt, got %v", resMap["stdout"])
	}

	// 4. Verify Audit Log
	entries, _ := logger.Query(audit.Filter{})
	found := false
	for _, entry := range entries {
		if entry.Type == audit.EventCommand && entry.Command == "find . -name test.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Command not found in audit log")
	}
}
