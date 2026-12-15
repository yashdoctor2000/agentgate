// Package hookout turns a gateway Decision into each agent's hook response.
package hookout

import (
	"encoding/json"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

// Response is what the hook binary writes and exits with.
type Response struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// For formats d for the given agent.
func For(agent string, d action.Decision) Response {
	reason := d.Reason
	if reason == "" {
		reason = "agentgate rule: " + d.Rule
	}
	switch agent {
	case "claude":
		return claude(d.Verdict, reason)
	case "codex":
		return codex(d.Verdict, reason)
	default: // kiro and other exit-code style hooks
		return exitCode(d.Verdict, reason)
	}
}

// Claude Code: JSON on stdout, exit 0. "ask" hands the call to Claude
// Code's own permission prompt until the dashboard approval hold exists.
func claude(v action.Verdict, reason string) Response {
	out := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       string(v),
			"permissionDecisionReason": reason,
		},
	}
	b, _ := json.Marshal(out)
	return Response{Stdout: string(b)}
}

// Codex: an empty object lets the call run under Codex's own approval
// settings; exit code 2 with a reason on stderr blocks it.
// TODO: confirm Codex's structured allow/deny output and use it.
func codex(v action.Verdict, reason string) Response {
	if v == action.Deny {
		return Response{Stderr: "Blocked by agentgate: " + reason, ExitCode: 2}
	}
	return Response{Stdout: "{}"} // allow and ask both defer to Codex's approval policy
}

// Kiro and similar: exit 0 to continue, exit 2 to block (stderr goes back
// to the agent). No native "ask", so ask blocks with an explanation.
func exitCode(v action.Verdict, reason string) Response {
	switch v {
	case action.Deny:
		return Response{Stderr: "Blocked by agentgate: " + reason, ExitCode: 2}
	case action.Ask:
		return Response{Stderr: "agentgate needs human approval: " + reason, ExitCode: 2}
	default:
		return Response{}
	}
}
