package audit

import (
	"os"
	"testing"
	"time"
)

func TestAuditLogger(t *testing.T) {
	tmpFile := "test_audit.jsonl"
	defer os.Remove(tmpFile)

	logger := New(tmpFile)

	exitCode := 0
	logger.Log(AuditEntry{
		Type:       EventCommand,
		NodeID:     "node1",
		Command:    "ls",
		ExitCode:   &exitCode,
		Timestamp:  time.Now().Add(-10 * time.Minute),
	})

	logger.Log(AuditEntry{
		Type:       EventSSHConnect,
		NodeID:     "node2",
		Timestamp:  time.Now(),
	})

	// Test Query all
	entries, err := logger.Query(Filter{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 2 {
		t.Errorf("Expected 2 entries, got %d", len(entries))
	}

	// Test Filter by NodeID
	entries, _ = logger.Query(Filter{NodeID: "node1"})
	if len(entries) != 1 || entries[0].NodeID != "node1" {
		t.Errorf("NodeID filter failed")
	}

	// Test Filter by Time
	entries, _ = logger.Query(Filter{StartTime: time.Now().Add(-5 * time.Minute)})
	if len(entries) != 1 || entries[0].NodeID != "node2" {
		t.Errorf("Time filter failed")
	}
}
