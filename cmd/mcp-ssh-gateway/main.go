package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"mcp-ssh-gateway/internal/approval"
	"mcp-ssh-gateway/internal/audit"
	"mcp-ssh-gateway/internal/config"
	"mcp-ssh-gateway/internal/keystore"
	"mcp-ssh-gateway/internal/mcp"
	"mcp-ssh-gateway/internal/policy"
	"mcp-ssh-gateway/internal/ssh"

	"golang.org/x/term"
)

func main() {
	configPath := flag.String("config", filepath.Join(config.GetDefaultConfigDir(), "config.json"), "Path to config file")
	transportFlag := flag.String("transport", "", "Override transport (stdio, http, both)")
	flag.Parse()

	if len(flag.Args()) > 0 {
		switch flag.Arg(0) {
		case "keystore":
			handleKeystoreCLI(flag.Args()[1:])
			return
		}
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Printf("Error loading config: %v\n", err)
		fmt.Printf("Make sure to initialize config and keystore first.\n")
		os.Exit(1)
	}

	if *transportFlag != "" {
		cfg.Transport = *transportFlag
	}

	// 1. Keystore Unlock
	ks := keystore.New()
	unlocked := false

	// Try environment variable first for non-interactive startup (e.g. Claude Desktop)
	if envPass := os.Getenv("MCP_SSH_KEYSTORE_PASSPHRASE"); envPass != "" {
		err = ks.Load(cfg.KeystorePath, envPass)
		if err == nil {
			unlocked = true
		} else {
			fmt.Fprintf(os.Stderr, "Error loading keystore with passphrase from environment: %v\n", err)
		}
	}

	if !unlocked {
		// Only attempt interactive prompt if stdin is a terminal
		if term.IsTerminal(int(os.Stdin.Fd())) {
			for i := 0; i < 3; i++ {
				fmt.Fprintf(os.Stderr, "Enter keystore passphrase: ")
				passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintf(os.Stderr, "\n")
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error reading passphrase: %v\n", err)
					continue
				}

				err = ks.Load(cfg.KeystorePath, string(passphrase))
				if err == nil {
					unlocked = true
					break
				}
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			}
		} else {
			fmt.Fprintf(os.Stderr, "Keystore is locked and stdin is not a terminal. Provide passphrase via MCP_SSH_KEYSTORE_PASSPHRASE environment variable.\n")
		}
	}

	if !unlocked {
		fmt.Println("Too many failed attempts. Exiting.")
		os.Exit(1)
	}

	// 2. Initialize components
	logger := audit.New(cfg.AuditLogPath)
	pool := ssh.NewSessionPool()
	engine := policy.NewEngine(cfg)
	approvalMgr := approval.NewManager()
	mcpServer := mcp.NewMCPServer(cfg, ks, logger, pool, engine, approvalMgr)

	// 3. Graceful Shutdown
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigs
		fmt.Printf("\nReceived signal %v, shutting down...\n", sig)

		done := make(chan bool, 1)
		go func() {
			pool.CloseAll()
			done <- true
		}()

		select {
		case <-done:
			fmt.Println("Cleanup complete.")
		case <-time.After(5 * time.Second):
			fmt.Println("Shutdown timed out, forcing exit.")
		}
		os.Exit(0)
	}()

	// 4. Start Server
	switch cfg.Transport {
	case "stdio":
		mcpServer.ServeStdio()
	case "http":
		mcpServer.ServeHTTP(cfg.HTTPPort)
	case "both":
		go mcpServer.ServeHTTP(cfg.HTTPPort)
		mcpServer.ServeStdio()
	default:
		fmt.Printf("Unknown transport: %s\n", cfg.Transport)
		os.Exit(1)
	}
}

func handleKeystoreCLI(args []string) {
	fs := flag.NewFlagSet("keystore", flag.ExitOnError)
	initCmd := fs.Bool("init", false, "Initialize or update a key in the keystore")
	keyPath := fs.String("key", "", "Path to SSH private key file")
	keyName := fs.String("name", "", "Name for the key in keystore")
	keystorePath := fs.String("keystore", "", "Path to keystore file")
	fs.Parse(args)

	if !*initCmd || *keyPath == "" || *keyName == "" || *keystorePath == "" {
		fmt.Println("Usage: mcp-ssh-gateway keystore --init --key ~/.ssh/id_ed25519 --name mykey --keystore ./keys.enc")
		return
	}

	pemData, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Printf("Error reading key file: %v\n", err)
		return
	}

	ks := keystore.New()
	fmt.Fprintf(os.Stderr, "Enter keystore passphrase: ")
	passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintf(os.Stderr, "\n")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading passphrase: %v\n", err)
		return
	}

	// Try to load existing keystore if it exists
	if _, err := os.Stat(*keystorePath); err == nil {
		err = ks.Load(*keystorePath, string(passphrase))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading existing keystore: %v (incorrect passphrase?)\n", err)
			return
		}
	}

	ks.AddKey(*keyName, pemData)
	err = ks.Save(*keystorePath, string(passphrase))
	if err != nil {
		fmt.Printf("Error saving keystore: %v\n", err)
		return
	}
	fmt.Println("Keystore updated successfully.")
}
