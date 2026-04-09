package ssh

import (
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Client struct {
	sshClient *ssh.Client
	nodeID    string
	host      string
	port      int
	username  string
	signer    ssh.Signer
}

type SessionPool struct {
	mu      sync.Mutex
	clients map[string]*Client
}

func NewSessionPool() *SessionPool {
	return &SessionPool{
		clients: make(map[string]*Client),
	}
}

func (p *SessionPool) GetClient(nodeID, host string, port int, username string, pemData []byte) (*Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if client, ok := p.clients[nodeID]; ok {
		// Check if connection is still alive
		_, _, err := client.sshClient.SendRequest("keepalive@openssh.com", true, nil)
		if err == nil {
			return client, nil
		}
		// Connection dead, remove and reconnect
		client.sshClient.Close()
		delete(p.clients, nodeID)
	}

	signer, err := ssh.ParsePrivateKey(pemData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	config := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Spec implies HomeLab, simpler for now
		Timeout:         10 * time.Second,
	}

	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return nil, fmt.Errorf("failed to dial SSH: %w", err)
	}

	client := &Client{
		sshClient: conn,
		nodeID:    nodeID,
		host:      host,
		port:      port,
		username:  username,
		signer:    signer,
	}

	p.clients[nodeID] = client
	return client, nil
}

func (p *SessionPool) Disconnect(nodeID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if client, ok := p.clients[nodeID]; ok {
		err := client.sshClient.Close()
		delete(p.clients, nodeID)
		return err
	}
	return fmt.Errorf("node_not_connected")
}

func (p *SessionPool) CloseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, client := range p.clients {
		client.sshClient.Close()
	}
	p.clients = make(map[string]*Client)
}

func (c *Client) Exec(command string, timeout time.Duration) (stdout []byte, stderr []byte, exitCode int, err error) {
	session, err := c.sshClient.NewSession()
	if err != nil {
		return nil, nil, 0, err
	}
	defer session.Close()

	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		return nil, nil, 0, err
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		return nil, nil, 0, err
	}

	if err := session.Start(command); err != nil {
		return nil, nil, 0, err
	}

	done := make(chan error, 1)
	go func() {
		stdout, _ = io.ReadAll(stdoutPipe)
		stderr, _ = io.ReadAll(stderrPipe)
		done <- session.Wait()
	}()

	select {
	case err := <-done:
		if err != nil {
			if exitErr, ok := err.(*ssh.ExitError); ok {
				return stdout, stderr, exitErr.ExitStatus(), nil
			}
			return stdout, stderr, -1, err
		}
		return stdout, stderr, 0, nil
	case <-time.After(timeout):
		session.Signal(ssh.SIGKILL)
		return stdout, stderr, -1, fmt.Errorf("command timed out after %v", timeout)
	}
}

func (p *SessionPool) GetConnectionStatus(nodeID string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.clients[nodeID]; ok {
		return "connected"
	}
	return "disconnected"
}
