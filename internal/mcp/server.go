package mcp

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"mcp-ssh-gateway/internal/approval"
	"mcp-ssh-gateway/internal/audit"
	"mcp-ssh-gateway/internal/config"
	"mcp-ssh-gateway/internal/keystore"
	"mcp-ssh-gateway/internal/policy"
	"mcp-ssh-gateway/internal/ssh"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"golang.org/x/crypto/bcrypt"
)

type MCPServer struct {
	server   *server.MCPServer
	config   *config.Config
	ks       *keystore.Keystore
	audit    *audit.Logger
	pool     *ssh.SessionPool
	policy   *policy.Engine
	approval *approval.Manager
}

func NewMCPServer(cfg *config.Config, ks *keystore.Keystore, audit *audit.Logger, pool *ssh.SessionPool, policy *policy.Engine, approval *approval.Manager) *MCPServer {
	s := server.NewMCPServer(
		"mcp-ssh-gateway",
		"1.0.0",
		server.WithLogging(),
	)

	ms := &MCPServer{
		server:   s,
		config:   cfg,
		ks:       ks,
		audit:    audit,
		pool:     pool,
		policy:   policy,
		approval: approval,
	}

	ms.registerTools()
	return ms
}

type (
	ConnectNodeArgs struct {
		NodeID string `json:"node_id" jsonschema:"required,description=Node ID to connect to"`
	}
	DisconnectNodeArgs struct {
		NodeID string `json:"node_id" jsonschema:"required,description=Node ID to disconnect"`
	}
	ExecCommandArgs struct {
		NodeID   string `json:"node_id" jsonschema:"required,description=Node ID to execute on"`
		Command  string `json:"command" jsonschema:"required,description=Command to execute"`
		TimeoutS int    `json:"timeout_s,omitempty" jsonschema:"description=Timeout in seconds"`
	}
	UpdateConfigArgs struct {
		AdminPassphrase string `json:"admin_passphrase" jsonschema:"required,description=Admin passphrase"`
		PatchJSON       string `json:"patch_json" jsonschema:"required,description=JSON Patch string"`
	}
	AuditQueryArgs struct {
		NodeID    string `json:"node_id,omitempty" jsonschema:"description=Filter by Node ID"`
		StartTime string `json:"start_time,omitempty" jsonschema:"description=Filter by start time (RFC3339)"`
		EndTime   string `json:"end_time,omitempty" jsonschema:"description=Filter by end time (RFC3339)"`
	}
)

func (s *MCPServer) registerTools() {
	s.server.AddTool(mcp.NewTool("list_nodes",
		mcp.WithDescription("List all registered SSH nodes"),
	), s.handleListNodes)

	s.server.AddTool(mcp.NewTool("connect_node",
		mcp.WithDescription("Pre-warm SSH connection to a node"),
		mcp.WithInputSchema[ConnectNodeArgs](),
	), mcp.NewTypedToolHandler(s.handleConnectNode))

	s.server.AddTool(mcp.NewTool("disconnect_node",
		mcp.WithDescription("Close SSH connection to a node"),
		mcp.WithInputSchema[DisconnectNodeArgs](),
	), mcp.NewTypedToolHandler(s.handleDisconnectNode))

	s.server.AddTool(mcp.NewTool("exec_command",
		mcp.WithDescription("Execute a command on a remote node"),
		mcp.WithInputSchema[ExecCommandArgs](),
	), mcp.NewTypedToolHandler(s.handleExecCommand))

	s.server.AddTool(mcp.NewTool("get_policy",
		mcp.WithDescription("Get current effective policy (redacted)"),
	), s.handleGetPolicy)

	s.server.AddTool(mcp.NewTool("update_config",
		mcp.WithDescription("Update configuration using JSON Patch (admin gated)"),
		mcp.WithInputSchema[UpdateConfigArgs](),
	), mcp.NewTypedToolHandler(s.handleUpdateConfig))

	s.server.AddTool(mcp.NewTool("audit_query",
		mcp.WithDescription("Query audit logs"),
		mcp.WithInputSchema[AuditQueryArgs](),
	), mcp.NewTypedToolHandler(s.handleAuditQuery))
}

func (s *MCPServer) handleListNodes(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	nodes := s.config.GetNodes()
	type nodeInfo struct {
		ID       string `json:"id"`
		Host     string `json:"host"`
		Username string `json:"username"`
		Status   string `json:"connection_status"`
	}
	info := make([]nodeInfo, len(nodes))
	for i, n := range nodes {
		info[i] = nodeInfo{
			ID:       n.ID,
			Host:     n.Host,
			Username: n.Username,
			Status:   s.pool.GetConnectionStatus(n.ID),
		}
	}
	return toolResult(info)
}

func (s *MCPServer) handleConnectNode(ctx context.Context, request mcp.CallToolRequest, args ConnectNodeArgs) (*mcp.CallToolResult, error) {
	nodeID := args.NodeID
	_, err := s.getSSHClient(nodeID)
	if err != nil {
		return toolError("connection_failed", err.Error())
	}
	s.audit.Log(audit.AuditEntry{Type: audit.EventSSHConnect, NodeID: nodeID})
	return toolSuccess("Connected")
}

func (s *MCPServer) handleDisconnectNode(ctx context.Context, request mcp.CallToolRequest, args DisconnectNodeArgs) (*mcp.CallToolResult, error) {
	nodeID := args.NodeID
	err := s.pool.Disconnect(nodeID)
	if err != nil {
		return toolError("node_not_connected", err.Error())
	}
	s.audit.Log(audit.AuditEntry{Type: audit.EventSSHDisconnect, NodeID: nodeID})
	return toolSuccess("Disconnected")
}

func (s *MCPServer) handleExecCommand(ctx context.Context, request mcp.CallToolRequest, args ExecCommandArgs) (*mcp.CallToolResult, error) {
	nodeID := args.NodeID
	command := args.Command
	timeoutS := args.TimeoutS
	if timeoutS == 0 {
		timeoutS = 60
	}

	// 1. Policy Evaluation
	action, reason := s.policy.Evaluate(nodeID, command)

	var approved bool
	var trusted bool
	var err error
	var approvedBy string

	switch action {
	case config.PolicyTrustToGo:
		approved = true
		approvedBy = "policy_engine"
	case config.PolicyAlwaysAsk, config.PolicyMix:
		// Need to get username for the prompt
		username := ""
		for _, n := range s.config.GetNodes() {
			if n.ID == nodeID {
				username = n.Username
				break
			}
		}
		approved, trusted, err = s.approval.RequestApproval(nodeID, username, command, reason)
		if err != nil {
			return toolError("command_denied", err.Error())
		}
		if !approved {
			s.audit.Log(audit.AuditEntry{
				Type:           audit.EventCommand,
				NodeID:         nodeID,
				Command:        command,
				PolicyMode:     string(action),
				PolicyDecision: "denied",
			})
			return toolError("command_denied", "Operator denied the command")
		}
		if trusted {
			approvedBy = "operator_session_trust"
		} else {
			approvedBy = "operator"
		}
	}

	// 2. Execution
	client, err := s.getSSHClient(nodeID)
	if err != nil {
		return toolError("node_not_found", err.Error())
	}

	stdout, stderr, exitCode, err := client.Exec(command, time.Duration(timeoutS)*time.Second)

	s.audit.Log(audit.AuditEntry{
		Type:           audit.EventCommand,
		NodeID:         nodeID,
		Command:        command,
		PolicyMode:     string(action),
		PolicyDecision: "approved",
		ApprovedBy:     approvedBy,
		ExitCode:       &exitCode,
	})

	if err != nil {
		return toolResult(map[string]interface{}{
			"stdout":      string(stdout),
			"stderr":      string(stderr),
			"exit_code":   exitCode,
			"error":       err.Error(),
			"approved_by": approvedBy,
		})
	}

	return toolResult(map[string]interface{}{
		"stdout":      string(stdout),
		"stderr":      string(stderr),
		"exit_code":   exitCode,
		"approved_by": approvedBy,
	})
}

func (s *MCPServer) handleGetPolicy(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return toolResult(map[string]interface{}{
		"default_policy": s.config.GetDefaultPolicy(),
		"policies":       s.config.GetPolicies(),
	})
}

func (s *MCPServer) handleUpdateConfig(ctx context.Context, request mcp.CallToolRequest, args UpdateConfigArgs) (*mcp.CallToolResult, error) {
	passphrase := args.AdminPassphrase
	patchJSON := args.PatchJSON

	err := bcrypt.CompareHashAndPassword([]byte(s.config.AdminPassphraseHash), []byte(passphrase))
	if err != nil {
		s.audit.Log(audit.AuditEntry{Type: audit.EventConfigChange, AuthResult: "failed"})
		return toolError("auth_failed", "Invalid admin passphrase")
	}

	err = s.config.Patch([]byte(patchJSON))
	if err != nil {
		s.audit.Log(audit.AuditEntry{Type: audit.EventConfigChange, AuthResult: "success", Message: "patch failed: " + err.Error()})
		return toolError("validation_error", err.Error())
	}

	s.audit.Log(audit.AuditEntry{Type: audit.EventConfigChange, AuthResult: "success"})
	return toolSuccess("Config updated")
}

func (s *MCPServer) handleAuditQuery(ctx context.Context, request mcp.CallToolRequest, args AuditQueryArgs) (*mcp.CallToolResult, error) {
	filter := audit.Filter{}
	if args.NodeID != "" {
		filter.NodeID = args.NodeID
	}
	if args.StartTime != "" {
		filter.StartTime, _ = time.Parse(time.RFC3339, args.StartTime)
	}
	if args.EndTime != "" {
		filter.EndTime, _ = time.Parse(time.RFC3339, args.EndTime)
	}

	entries, err := s.audit.Query(filter)
	if err != nil {
		return toolError("query_failed", err.Error())
	}
	return toolResult(entries)
}

func (s *MCPServer) getSSHClient(nodeID string) (*ssh.Client, error) {
	var targetNode *config.Node
	for _, n := range s.config.GetNodes() {
		if n.ID == nodeID {
			targetNode = &n
			break
		}
	}
	if targetNode == nil {
		return nil, fmt.Errorf("node_not_found")
	}

	pemData, ok := s.ks.GetKey(targetNode.KeyID)
	if !ok {
		return nil, fmt.Errorf("key_not_found")
	}

	port := targetNode.Port
	if port == 0 {
		port = 22
	}

	return s.pool.GetClient(nodeID, targetNode.Host, port, targetNode.Username, pemData)
}

func (s *MCPServer) ServeStdio() {
	server.ServeStdio(s.server)
}

func (s *MCPServer) ServeHTTP(port int) {
	handler := server.NewSSEServer(s.server)
	fmt.Printf("MCP HTTP/SSE Server listening on :%d\n", port)
	http.Handle("/sse", handler.SSEHandler())
	http.Handle("/message", handler.MessageHandler())
	http.ListenAndServe(fmt.Sprintf(":%d", port), nil)
}

func toolResult(v interface{}) (*mcp.CallToolResult, error) {
	return mcp.NewToolResultJSON(v)
}

func toolSuccess(msg string) (*mcp.CallToolResult, error) {
	return mcp.NewToolResultText(msg), nil
}

func toolError(code, msg string) (*mcp.CallToolResult, error) {
	// Requirements say "return as standard MCP/JSON-RPC errors"
	// and "consistent error schema { error_code, message }".
	// In mark3labs/mcp-go, returning an error from the handler results in an MCP error response.
	return nil, fmt.Errorf("[%s] %s", code, msg)
}
