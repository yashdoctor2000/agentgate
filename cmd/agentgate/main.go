// Command agentgate is the main program. For now it wraps stdio MCP servers.
//
//	agentgate mcp-proxy [--policy FILE] [--db FILE] --server NAME -- <upstream command> [args...]
//	agentgate version
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"agentgate/internal/local"
	"agentgate/internal/mcpproxy"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "mcp-proxy":
		err = mcpProxy(os.Args[2:])
	case "version":
		fmt.Println("agentgate", version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentgate:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  agentgate mcp-proxy [--policy FILE] [--db FILE] --server NAME -- <command> [args...]
  agentgate version`)
}

func mcpProxy(args []string) error {
	fs := flag.NewFlagSet("mcp-proxy", flag.ExitOnError)
	name := fs.String("server", "", "server name used in policy rules (required)")
	policyPath := fs.String("policy", os.Getenv("AGENTGATE_POLICY"), "policy file (default: ~/.agentgate/policy.json, else built in)")
	dbPath := fs.String("db", os.Getenv("AGENTGATE_DB"), "SQLite file (default: ~/.agentgate/agentgate.db)")
	fs.Parse(args)
	rest := fs.Args()
	if *name == "" || len(rest) == 0 {
		return errors.New("mcp-proxy needs --server NAME and an upstream command after --")
	}

	// Logs must go to stderr: stdout carries the MCP protocol.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	// If agentgate can't start, so does the proxy: an MCP server that can't
	// be checked is not allowed through.
	l, err := local.Open(*policyPath, *dbPath)
	if err != nil {
		return err
	}
	defer l.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := &mcpproxy.Proxy{Server: *name, SessionID: "mcp-" + randomID(), Decider: l}
	runErr := p.Run(ctx, exec.CommandContext(ctx, rest[0], rest[1:]...), os.Stdin, os.Stdout)
	if err := l.Store.Err(); err != nil {
		slog.Warn("database problem during this session", "err", err)
	}
	return runErr
}

func randomID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}
