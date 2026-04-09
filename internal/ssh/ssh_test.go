package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

func TestSessionPool(t *testing.T) {
	// 1. Generate a test key
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privBytes,
	}
	pemData := pem.EncodeToMemory(pemBlock)

	// 2. Start a mock SSH server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)

	s := &ssh.Server{
		Handler: func(s ssh.Session) {
			if s.RawCommand() == "hello" {
				fmt.Fprint(s, "world")
			} else {
				fmt.Fprint(s, "unknown")
			}
		},
		PublicKeyHandler: func(ctx ssh.Context, key ssh.PublicKey) bool {
			return ssh.KeysEqual(key, sshPub)
		},
	}
	go s.Serve(ln)
	defer s.Close()

	// 3. Test SessionPool
	pool := NewSessionPool()

	// First connection
	client, err := pool.GetClient("test-node", addr.IP.String(), addr.Port, "test-user", pemData)
	if err != nil {
		t.Fatalf("Failed to get client: %v", err)
	}

	stdout, _, exitCode, err := client.Exec("hello", 5*time.Second)
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if string(stdout) != "world" {
		t.Errorf("Expected world, got %s", string(stdout))
	}
	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	// Re-use connection
	client2, err := pool.GetClient("test-node", addr.IP.String(), addr.Port, "test-user", pemData)
	if err != nil {
		t.Fatalf("Failed to get client again: %v", err)
	}
	if client != client2 {
		t.Error("Expected same client instance to be returned from pool")
	}

	// Disconnect
	err = pool.Disconnect("test-node")
	if err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
	if pool.GetConnectionStatus("test-node") != "disconnected" {
		t.Error("Node should be disconnected")
	}
}
