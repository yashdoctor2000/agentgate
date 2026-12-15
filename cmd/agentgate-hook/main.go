// Command agentgate-hook is the PreToolUse hook that coding agents call.
//
// It reads the agent's hook JSON from stdin, asks the gateway for a
// decision, and answers in that agent's format.
//
//	agentgate-hook --agent claude|codex|kiro [--gateway URL]
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/yashdoctor2000/agentgate/internal/adapters"
	"github.com/yashdoctor2000/agentgate/internal/client"
	"github.com/yashdoctor2000/agentgate/internal/hookout"
)

func main() {
	agent := flag.String("agent", "", "claude, codex or kiro (required)")
	gateway := flag.String("gateway", envOr("AGENTGATE_URL", client.DefaultURL), "gateway URL")
	flag.Parse()

	switch *agent {
	case "claude", "codex", "kiro":
	default:
		fmt.Fprintln(os.Stderr, "agentgate-hook: --agent must be claude, codex or kiro")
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

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	d, err := client.New(*gateway).Decide(ctx, a)
	if err != nil {
		d = client.FailSafe(a, err)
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

// warnAndAllow handles payloads we can't understand. Blocking every call on
// a parsing bug would make the agent unusable, so we log loudly and step aside.
func warnAndAllow(err error) {
	fmt.Fprintln(os.Stderr, "agentgate-hook: could not read hook input, not enforcing:", err)
	os.Exit(0)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
