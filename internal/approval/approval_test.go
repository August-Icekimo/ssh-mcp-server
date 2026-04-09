package approval

import (
	"io"
	"os"
	"testing"
	"time"
)

func TestApprovalManager(t *testing.T) {
	os.Setenv("GO_TEST", "true")
	defer os.Unsetenv("GO_TEST")

	manager := NewManager()

	// Mock stdin for automated testing
	r, w, _ := os.Pipe()
	oldStdin := osStdin
	osStdin = r
	defer func() { osStdin = oldStdin }()

	// Test 'y' approval
	go func() {
		time.Sleep(100 * time.Millisecond)
		w.Write([]byte("y\n"))
	}()

	approved, trusted, err := manager.RequestApprovalWithTimeout("node1", "user", "ls", "reason", 2*time.Second)
	if err != nil {
		t.Fatalf("Approval request failed: %v", err)
	}
	if !approved || trusted {
		t.Errorf("Expected approved=true, trusted=false; got %v, %v", approved, trusted)
	}

	// Test 's' session trust
	go func() {
		time.Sleep(100 * time.Millisecond)
		w.Write([]byte("s\n"))
	}()

	approved, trusted, err = manager.RequestApprovalWithTimeout("node2", "user", "whoami", "reason", 2*time.Second)
	if err != nil {
		t.Fatalf("Approval request failed: %v", err)
	}
	if !approved || !trusted {
		t.Errorf("Expected approved=true, trusted=true; got %v, %v", approved, trusted)
	}

	// Test session trust skip
	approved, trusted, err = manager.RequestApproval("node2", "user", "whoami", "reason")
	if err != nil {
		t.Fatalf("Approval request failed: %v", err)
	}
	if !approved || trusted {
		t.Errorf("Expected approved=true (skipped prompt), trusted=false; got %v, %v", approved, trusted)
	}

	w.Close()
	io.ReadAll(r) // Clean up
}
