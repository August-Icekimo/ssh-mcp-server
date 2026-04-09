package approval

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type Request struct {
	ID           string
	NodeID       string
	Username     string
	Command      string
	PolicyReason string
	Timestamp    time.Time
	ResponseChan chan Response
	Timeout      time.Duration
}

type Response struct {
	Approved bool
	Trusted  bool // If 's' was pressed
}

type Manager struct {
	mu           sync.Mutex
	queue        []*Request
	isProcessing bool
	sessionTrust map[string][]string // nodeID -> list of trusted command regexes (simplified to exact for now, or prefix)
}

func NewManager() *Manager {
	return &Manager{
		sessionTrust: make(map[string][]string),
	}
}

func (m *Manager) RequestApproval(nodeID, username, command, reason string) (bool, bool, error) {
	return m.RequestApprovalWithTimeout(nodeID, username, command, reason, 300*time.Second)
}

func (m *Manager) RequestApprovalWithTimeout(nodeID, username, command, reason string, timeout time.Duration) (bool, bool, error) {
	// Check session trust first
	m.mu.Lock()
	if trustedCmds, ok := m.sessionTrust[nodeID]; ok {
		for _, trusted := range trustedCmds {
			if trusted == command {
				m.mu.Unlock()
				return true, false, nil
			}
		}
	}

	req := &Request{
		NodeID:       nodeID,
		Username:     username,
		Command:      command,
		PolicyReason: reason,
		Timestamp:    time.Now(),
		ResponseChan: make(chan Response, 1),
		Timeout:      timeout,
	}
	m.queue = append(m.queue, req)
	wasProcessing := m.isProcessing
	m.isProcessing = true
	m.mu.Unlock()

	if !wasProcessing {
		go m.processQueue()
	}

	select {
	case resp := <-req.ResponseChan:
		if resp.Trusted {
			m.mu.Lock()
			m.sessionTrust[nodeID] = append(m.sessionTrust[nodeID], command)
			m.mu.Unlock()
		}
		return resp.Approved, resp.Trusted, nil
	case <-time.After(timeout):
		return false, false, fmt.Errorf("command not approved (timeout)")
	}
}

func (m *Manager) processQueue() {
	for {
		m.mu.Lock()
		if len(m.queue) == 0 {
			m.isProcessing = false
			m.mu.Unlock()
			return
		}
		req := m.queue[0]
		m.queue = m.queue[1:]
		m.mu.Unlock()

		// Check if request is already timed out
		if time.Since(req.Timestamp) > req.Timeout {
			continue
		}

		resp := m.promptOperator(req)

		select {
		case req.ResponseChan <- resp:
		default:
			// Request timed out and no one is listening
		}
	}
}

func (m *Manager) promptOperator(req *Request) Response {
	var input *bufio.Scanner
	var output io.Writer
	var closer io.Closer

	// Try to use /dev/tty but check if we are in a terminal first
	if isTerminal() {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err == nil {
			input = bufio.NewScanner(tty)
			output = tty
			closer = tty
		}
	}

	if input == nil {
		// If we are not in a terminal and /dev/tty failed, we MUST NOT fallback to Stdin/Stdout
		// because they might be used for the MCP protocol (stdio transport).
		// EXCEPT in tests where we might mock os.Stdin.
		if os.Getenv("GO_TEST") == "true" {
			input = bufio.NewScanner(osStdin)
			output = os.Stdout
		} else {
			return Response{Approved: false}
		}
	}
	if closer != nil {
		defer closer.Close()
	}

	fmt.Fprintf(output, "\n--- PENDING APPROVAL ---\n")
	fmt.Fprintf(output, "Timestamp: %d\n", req.Timestamp.Unix())
	fmt.Fprintf(output, "Node:      %s\n", req.NodeID)
	fmt.Fprintf(output, "User:      %s\n", req.Username)
	fmt.Fprintf(output, "Command:   %s\n", req.Command)
	fmt.Fprintf(output, "Reason:    %s\n", req.PolicyReason)
	fmt.Fprintf(output, "Approve? [y]es / [n]o / [s]ession-trust: ")

	done := make(chan bool, 1)
	var text string
	go func() {
		if input.Scan() {
			text = strings.ToLower(strings.TrimSpace(input.Text()))
		}
		done <- true
	}()

	select {
	case <-done:
	case <-time.After(time.Until(req.Timestamp.Add(req.Timeout))):
		fmt.Fprintf(output, "\nApproval timed out.\n")
		return Response{Approved: false}
	}

	switch text {
	case "y":
		return Response{Approved: true}
	case "s":
		return Response{Approved: true, Trusted: true}
	default:
		return Response{Approved: false}
	}
}
