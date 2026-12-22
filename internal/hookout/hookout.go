// Package hookout turns a gateway Decision into each agent's hook response.
package hookout

import (
	"encoding/json"

	"agentgate/internal/action"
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
	case "kiro":
		return kiro(d.Verdict, reason)
	case "antigravity":
		return antigravity(d.Verdict, reason)
	default: // other exit-code style hooks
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

// Antigravity: every decision is JSON on stdout with exit 0, including deny.
// A non-zero exit, a timeout or bad JSON makes Antigravity let the call run,
// so a block must be an explicit {"decision": "deny"}.
func antigravity(v action.Verdict, reason string) Response {
	b, _ := json.Marshal(map[string]any{
		"decision": string(v), // allow, ask or deny
		"reason":   reason,
	})
	return Response{Stdout: string(b)}
}

// Kiro: allow and deny use exit codes. "ask" sends the same JSON as Claude
// Code (exit 0). Kiro's docs do not describe this, but it was tested on
// Kiro CLI 3.13.0 (Windows): Kiro shows its own allow/deny prompt.
func kiro(v action.Verdict, reason string) Response {
	if v == action.Ask {
		return claude(v, reason)
	}
	return exitCode(v, reason)
}

// Other exit-code style hooks: exit 0 to continue, exit 2 to block (stderr
// goes back to the agent). No native "ask", so ask blocks with an explanation.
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
