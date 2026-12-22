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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"agentgate/internal/action"
	"agentgate/internal/adapters"
	"agentgate/internal/engine"
	"agentgate/internal/hookout"
	"agentgate/internal/policy"
	"agentgate/internal/store"
	"agentgate/policies"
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

// decide loads the policy, opens the database and asks the engine.
// If agentgate itself is broken it returns the fail-safe decision (reads
// allowed, everything else asks) and the reason as a warning.
func decide(a action.Action, policyPath, dbPath string) (action.Decision, error) {
	pol, err := loadPolicy(policyPath)
	if err != nil {
		return engine.FailSafe(a, err), err
	}
	if dbPath == "" {
		if dbPath, err = store.DefaultPath(); err != nil {
			return engine.FailSafe(a, err), err
		}
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return engine.FailSafe(a, err), err
	}
	defer st.Close()

	d := (&engine.Engine{Policy: pol, Sessions: st, Recorder: st}).Decide(a)
	// A database problem mid-call doesn't change this decision (a failed taint
	// read already counted as tainted) but the user should hear about it.
	return d, st.Err()
}

// loadPolicy picks the policy file as described in the package comment.
func loadPolicy(path string) (*policy.Policy, error) {
	if path != "" {
		return policy.Load(path)
	}
	if home, err := os.UserHomeDir(); err == nil {
		user := filepath.Join(home, ".agentgate", "policy.json")
		if _, err := os.Stat(user); err == nil {
			return policy.Load(user)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return policy.Parse(policies.Default, "built-in default")
}

// warnAndAllow handles payloads we can't understand. Blocking every call on
// a parsing bug would make the agent unusable, so we log loudly and step aside.
func warnAndAllow(err error) {
	fmt.Fprintln(os.Stderr, "agentgate-hook: could not read hook input, not enforcing:", err)
	os.Exit(0)
}
