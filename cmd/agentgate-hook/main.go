// Command agentgate-hook is the PreToolUse hook that coding agents call.
//
// It reads the agent's hook JSON from stdin, decides on its own using the
// policy file and the SQLite database, and answers in that agent's format.
// No server needs to be running.
//
//	agentgate-hook --agent claude|codex|kiro|antigravity [--policy FILE] [--db FILE]
//
// Policy: --policy, else $AGENTGATE_POLICY, else ~/.agentgate/policy.json if
// it exists, else the default policy built into the binary. It is read on
// every call, so edits apply immediately.
// Database: --db, else $AGENTGATE_DB, else ~/.agentgate/agentgate.db.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"agentgate/internal/action"
	"agentgate/internal/adapters"
	"agentgate/internal/engine"
	"agentgate/internal/hookout"
	"agentgate/internal/local"
)

func main() {
	agent := flag.String("agent", "", "claude, codex, kiro or antigravity (required)")
	policyPath := flag.String("policy", os.Getenv("AGENTGATE_POLICY"), "policy file (default: ~/.agentgate/policy.json, else built in)")
	dbPath := flag.String("db", os.Getenv("AGENTGATE_DB"), "SQLite file (default: ~/.agentgate/agentgate.db)")
	flag.Parse()

	switch *agent {
	case "claude", "codex", "kiro", "antigravity":
	default:
		fmt.Fprintln(os.Stderr, "agentgate-hook: --agent must be claude, codex, kiro or antigravity")
		os.Exit(1) // non-blocking error: the agent carries on
	}

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		warnAndAllow(err)
	}
	a, err := adapters.Parse(*agent, raw)
	if err != nil {
		warnAndAllow(err)
	}

	d, warn := decide(a, *policyPath, *dbPath)
	if warn != nil {
		fmt.Fprintln(os.Stderr, "agentgate-hook: warning:", warn)
	}

	resp := hookout.For(*agent, d)
	if resp.Stdout != "" {
		fmt.Fprintln(os.Stdout, resp.Stdout)
	}
	if resp.Stderr != "" {
		fmt.Fprintln(os.Stderr, resp.Stderr)
	}
	os.Exit(resp.ExitCode)
}

// decide opens the policy and database and asks the engine.
// If agentgate itself is broken it returns the fail-safe decision (reads
// allowed, everything else asks) and the reason as a warning.
func decide(a action.Action, policyPath, dbPath string) (action.Decision, error) {
	l, err := local.Open(policyPath, dbPath)
	if err != nil {
		return engine.FailSafe(a, err), err
	}
	defer l.Close()

	d := l.Decide(a)
	// A database problem mid-call doesn't change this decision (a failed taint
	// read already counted as tainted) but the user should hear about it.
	return d, l.Store.Err()
}

// warnAndAllow handles payloads we can't understand. Blocking every call on
// a parsing bug would make the agent unusable, so we log loudly and step aside.
func warnAndAllow(err error) {
	fmt.Fprintln(os.Stderr, "agentgate-hook: could not read hook input, not enforcing:", err)
	os.Exit(0)
}
