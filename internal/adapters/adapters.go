// Package adapters translates each coding agent's PreToolUse hook payload
// into an agent-neutral action.Action.
//
// Field names follow each tool's published hook docs as of Dec 2026:
//   - Claude Code: tool_name, tool_input, session_id, cwd
//   - Codex CLI:   tool_name, tool_input, session_id, cwd (edits arrive as apply_patch)
//   - Kiro CLI:    tool_name, tool_input (verify session field against your CLI version)
//
// Antigravity is not wired yet: confirm its hook payload format first.
package adapters

import (
	"encoding/json"
	"fmt"
	"strings"

	"agentgate/internal/action"
)

// HookInput is the common subset of fields the supported agents send on stdin.
type HookInput struct {
	HookEventName string         `json:"hook_event_name"`
	SessionID     string         `json:"session_id"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	CWD           string         `json:"cwd"`
}

// Parse decodes a raw hook payload and normalizes it for the given agent.
func Parse(agent string, raw []byte) (action.Action, error) {
	var in HookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return action.Action{}, fmt.Errorf("decode hook input: %w", err)
	}
	if in.ToolName == "" {
		return action.Action{}, fmt.Errorf("hook input has no tool_name")
	}
	return Normalize(agent, in), nil
}

// Normalize maps an agent-specific tool call to an Action.
func Normalize(agent string, in HookInput) action.Action {
	a := action.Action{
		Agent:     agent,
		SessionID: in.SessionID,
		Tool:      in.ToolName,
		Args:      in.ToolInput,
		CWD:       in.CWD,
	}
	if a.SessionID == "" {
		a.SessionID = agent + ":unknown"
	}

	// MCP tools: Claude Code and Codex use mcp__<server>__<tool>,
	// Kiro uses @<server>/<tool>.
	if server, tool, ok := splitMCPName(in.ToolName); ok {
		a.Kind, a.Server, a.Tool = action.MCPCall, server, tool
		return a
	}

	switch strings.ToLower(in.ToolName) {
	case "bash", "shell", "exec_command", "execute_bash", "execute_pwsh", "powershell", "local_shell":
		a.Kind = action.ShellExec
		a.Command = str(in.ToolInput, "command", "cmd")
	case "write", "edit", "multiedit", "notebookedit", "apply_patch", "fs_write":
		a.Kind = action.FileWrite
		a.Path = str(in.ToolInput, "file_path", "path", "notebook_path")
	case "read", "glob", "grep", "ls", "fs_read":
		a.Kind = action.FileRead
		a.Path = str(in.ToolInput, "file_path", "path", "pattern")
	case "webfetch", "websearch", "web_fetch", "web_search":
		a.Kind = action.WebFetch
		a.URL = str(in.ToolInput, "url", "query")
	default:
		a.Kind = action.Other
	}
	return a
}

func splitMCPName(name string) (server, tool string, ok bool) {
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		server, tool, ok = strings.Cut(rest, "__")
		return server, tool, ok && server != "" && tool != ""
	}
	if rest, found := strings.CutPrefix(name, "@"); found {
		server, tool, ok = strings.Cut(rest, "/")
		return server, tool, ok && server != "" && tool != ""
	}
	return "", "", false
}

// str returns the first non-empty string value among keys.
func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}
