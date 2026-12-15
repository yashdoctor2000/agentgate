// Package action defines the agent-neutral shapes that flow through agentgate.
//
// Every coding agent names its tools differently (Bash vs shell vs
// execute_bash, Edit vs apply_patch vs fs_write). Adapters translate each
// agent's tool call into an Action so a single policy covers all of them.
package action

import "time"

// Kind is the normalized category of a tool call.
type Kind string

const (
	ShellExec Kind = "shell.exec"
	FileRead  Kind = "file.read"
	FileWrite Kind = "file.write"
	WebFetch  Kind = "web.fetch"
	MCPCall   Kind = "mcp.call"
	Other     Kind = "other"
)

// Action is one tool call, described in agent-neutral terms.
type Action struct {
	Agent     string         `json:"agent"`             // claude, codex, kiro, antigravity, mcp-proxy
	SessionID string         `json:"session_id"`        // the agent's own session id
	Kind      Kind           `json:"kind"`              // normalized category
	Tool      string         `json:"tool"`              // the agent's raw tool name (or MCP tool name)
	Server    string         `json:"server,omitempty"`  // MCP server name, for mcp.call
	Command   string         `json:"command,omitempty"` // shell command, for shell.exec
	Path      string         `json:"path,omitempty"`    // file path, for file.*
	URL       string         `json:"url,omitempty"`     // target URL, for web.fetch
	Args      map[string]any `json:"args,omitempty"`    // raw tool input
	CWD       string         `json:"cwd,omitempty"`
}

// Verdict is what the gateway tells the agent to do.
type Verdict string

const (
	Allow Verdict = "allow"
	Ask   Verdict = "ask"
	Deny  Verdict = "deny"
)

// Severity orders verdicts so the strictest one wins.
func (v Verdict) Severity() int {
	switch v {
	case Deny:
		return 2
	case Ask:
		return 1
	default:
		return 0
	}
}

// Stricter returns whichever verdict is more restrictive.
func Stricter(a, b Verdict) Verdict {
	if b.Severity() > a.Severity() {
		return b
	}
	return a
}

// Decision is the gateway's answer for one Action.
type Decision struct {
	Verdict Verdict `json:"verdict"`
	Rule    string  `json:"rule,omitempty"`   // the rule that produced the verdict
	Reason  string  `json:"reason,omitempty"` // human-readable, shown to the agent
	Tainted bool    `json:"tainted"`          // session state after this call
}

// Event is what the recorder stores for every decision.
type Event struct {
	Time     time.Time `json:"time"`
	Action   Action    `json:"action"`
	Decision Decision  `json:"decision"`
}
