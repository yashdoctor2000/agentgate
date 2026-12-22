// Command agentgate is the main program: it shows the decision log, checks the
// setup and wraps stdio MCP servers.
//
//	agentgate install   [--dry-run] [--hook FILE] claude|kiro|antigravity|all
//	agentgate uninstall [--dry-run] [--purge] claude|kiro|antigravity|all
//	agentgate log    [--db FILE] [-n 20] [--blocked] [--session ID]
//	agentgate doctor [--policy FILE] [--db FILE]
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
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"agentgate/internal/doctor"
	"agentgate/internal/install"
	"agentgate/internal/local"
	"agentgate/internal/mcpproxy"
	"agentgate/internal/report"
	"agentgate/internal/store"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		err = installCmd(os.Args[2:], false)
	case "uninstall":
		err = installCmd(os.Args[2:], true)
	case "log":
		err = logCmd(os.Args[2:])
	case "doctor":
		err = doctorCmd(os.Args[2:])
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
  agentgate install   [--dry-run] [--hook FILE] claude|kiro|antigravity|all
  agentgate uninstall [--dry-run] [--purge] claude|kiro|antigravity|all
  agentgate log    [--db FILE] [-n 20] [--blocked] [--session ID]
  agentgate doctor [--policy FILE] [--db FILE]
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

// logCmd prints recent decisions. It never creates the database.
func logCmd(args []string) error {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	dbPath := fs.String("db", os.Getenv("AGENTGATE_DB"), "SQLite file (default: ~/.agentgate/agentgate.db)")
	n := fs.Int("n", 20, "how many recent calls to show")
	blocked := fs.Bool("blocked", false, "only calls that were asked about or denied")
	session := fs.String("session", "", "only this session id")
	fs.Parse(args)

	if *dbPath == "" {
		p, err := store.DefaultPath()
		if err != nil {
			return err
		}
		*dbPath = p
	}
	if _, err := os.Stat(*dbPath); os.IsNotExist(err) {
		return report.WriteLog(os.Stdout, nil, time.Local)
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	events, err := st.Recent(store.Filter{Limit: *n, OnlyBlocked: *blocked, Session: *session})
	if err != nil {
		return err
	}
	return report.WriteLog(os.Stdout, events, time.Local)
}

// doctorCmd checks the setup and fails if something is broken.
func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	policyPath := fs.String("policy", os.Getenv("AGENTGATE_POLICY"), "policy file")
	dbPath := fs.String("db", os.Getenv("AGENTGATE_DB"), "SQLite file")
	fs.Parse(args)

	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	var exeDir string
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if doctor.Run(os.Stdout, doctor.Options{
		Home: home, CWD: cwd, ExeDir: exeDir, PolicyPath: *policyPath, DBPath: *dbPath,
	}) > 0 {
		return errors.New("doctor found problems")
	}
	return nil
}

// installCmd adds or removes agentgate's hook in the user-level config of
// one agent, or of all of them.
func installCmd(args []string, uninstall bool) error {
	name := "install"
	if uninstall {
		name = "uninstall"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "show what would change, change nothing")
	hook := fs.String("hook", "", "path of agentgate-hook (default: next to agentgate)")
	purge := fs.Bool("purge", false, "uninstall only: also delete ~/.agentgate (database and policy)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("%s needs one agent: claude, kiro, antigravity or all (flags go before it)", name)
	}
	if *purge && !uninstall {
		return errors.New("--purge only works with uninstall")
	}

	agents := []string{fs.Arg(0)}
	if fs.Arg(0) == "all" {
		agents = install.Agents
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	o := install.Options{Home: home, DryRun: *dry, Out: os.Stdout}

	if !uninstall {
		if o.HookPath, err = findHook(*hook); err != nil {
			return err
		}
	}
	var failed int
	for _, a := range agents {
		var err error
		if uninstall {
			err = install.Uninstall(o, a)
		} else {
			err = install.Install(o, a)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", a, err)
			failed++
		}
	}
	if *purge {
		if err := install.Purge(o); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d agent(s) failed, see above", failed)
	}
	if !uninstall && !*dry {
		fmt.Println()
		doctorCmd(nil)
	}
	return nil
}

// findHook returns the absolute path of agentgate-hook.
func findHook(given string) (string, error) {
	name := "agentgate-hook"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidates := []string{given}
	if given == "" {
		candidates = nil
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
		}
	}
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs, nil
			}
		}
	}
	if given != "" {
		return "", fmt.Errorf("hook program %q not found", given)
	}
	return "", fmt.Errorf("%s not found next to agentgate; build it or pass --hook FILE", name)
}
