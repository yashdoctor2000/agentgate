// Command agentgate runs the gateway.
//
//	agentgate serve      [--addr 127.0.0.1:7420] [--policy policies/default.json] [--events data/events.jsonl]
//	agentgate mcp-proxy  --server NAME [--gateway URL] -- <upstream command> [args...]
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
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/yashdoctor2000/agentgate/internal/client"
	"github.com/yashdoctor2000/agentgate/internal/mcpproxy"
	"github.com/yashdoctor2000/agentgate/internal/policy"
	"github.com/yashdoctor2000/agentgate/internal/recorder"
	"github.com/yashdoctor2000/agentgate/internal/server"
	"github.com/yashdoctor2000/agentgate/internal/session"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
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
  agentgate serve     [--addr ADDR] [--policy FILE] [--events FILE]
  agentgate mcp-proxy --server NAME [--gateway URL] -- <command> [args...]
  agentgate version`)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7420", "listen address (keep it on localhost)")
	policyPath := fs.String("policy", "policies/default.json", "policy file")
	eventsPath := fs.String("events", "data/events.jsonl", "event log (JSON lines)")
	fs.Parse(args)

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	rec, err := recorder.NewJSONL(*eventsPath, 1024)
	if err != nil {
		return err
	}
	defer rec.Close()

	gw := &server.Gateway{Policy: pol, Sessions: session.NewStore(), Recorder: rec}
	srv := &http.Server{Addr: *addr, Handler: gw.Handler(), ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	slog.Info("agentgate listening", "addr", *addr, "policy", *policyPath, "rules", len(pol.Rules))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func mcpProxy(args []string) error {
	fs := flag.NewFlagSet("mcp-proxy", flag.ExitOnError)
	name := fs.String("server", "", "server name used in policy rules (required)")
	gateway := fs.String("gateway", client.DefaultURL, "gateway URL")
	fs.Parse(args)
	rest := fs.Args()
	if *name == "" || len(rest) == 0 {
		return errors.New("mcp-proxy needs --server NAME and an upstream command after --")
	}

	// Logs must go to stderr: stdout carries the MCP protocol.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := &mcpproxy.Proxy{Server: *name, SessionID: "mcp-" + randomID(), Decider: client.New(*gateway)}
	return p.Run(ctx, exec.CommandContext(ctx, rest[0], rest[1:]...), os.Stdin, os.Stdout)
}

func randomID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}
