package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type EventType string

const (
	EventSSHConnect    EventType = "ssh_connect"
	EventSSHDisconnect EventType = "ssh_disconnect"
	EventCommand       EventType = "command"
	EventConfigChange  EventType = "config_change"
)

type AuditEntry struct {
	Timestamp      time.Time   `json:"timestamp"`
	Type           EventType   `json:"type"`
	NodeID         string      `json:"node_id,omitempty"`
	Command        string      `json:"command,omitempty"`
	PolicyMode     string      `json:"policy_mode,omitempty"`
	PolicyDecision string      `json:"policy_decision,omitempty"`
	OperatorInput  string      `json:"operator_input,omitempty"`
	ExitCode       *int        `json:"exit_code,omitempty"`
	ChangedKeys    []string    `json:"changed_keys,omitempty"`
	AuthResult     string      `json:"auth_result,omitempty"`
	Message        string      `json:"message,omitempty"`
	ApprovedBy     string      `json:"approved_by,omitempty"`
}

type Logger struct {
	path string
	mu   sync.Mutex
}

func New(path string) *Logger {
	return &Logger{path: path}
}

func (l *Logger) Log(entry AuditEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}

	data, err := json.Marshal(entry)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to marshal audit entry: %v\n", err)
		return
	}

	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open audit log: %v\n", err)
		return
	}
	defer f.Close()

	if _, err := f.Write(append(data, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write to audit log: %v\n", err)
	}
}

type Filter struct {
	NodeID    string
	StartTime time.Time
	EndTime   time.Time
}

func (l *Logger) Query(filter Filter) ([]AuditEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []AuditEntry{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []AuditEntry
	decoder := json.NewDecoder(f)
	for decoder.More() {
		var entry AuditEntry
		if err := decoder.Decode(&entry); err != nil {
			return nil, err
		}

		if filter.NodeID != "" && entry.NodeID != filter.NodeID {
			continue
		}
		if !filter.StartTime.IsZero() && entry.Timestamp.Before(filter.StartTime) {
			continue
		}
		if !filter.EndTime.IsZero() && entry.Timestamp.After(filter.EndTime) {
			continue
		}

		entries = append(entries, entry)
	}

	return entries, nil
}
