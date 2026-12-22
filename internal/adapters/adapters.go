// Package adapters translates each coding agent's PreToolUse hook payload
// into an agent-neutral action.Action.
//
// Field names follow each tool's published hook docs as of Dec 2026:
//   - Claude Code: tool_name, tool_input, session_id, cwd
//   - Codex CLI:   tool_name, tool_input, session_id, cwd (edits arrive as apply_patch)
//   - Kiro CLI:    tool_name, tool_input, session_id, cwd
//   - Antigravity: camelCase, the call is nested as toolCall{name, args}
//
// Tool names and argument names differ per agent and per OS (Kiro on Windows
// uses execute_pwsh, Claude Code has a PowerShell tool). The tables below
// collect all of them; anything unknown that carries a command is still
// treated as a shell command so a new tool name cannot slip past the rules.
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

// antigravityInput is Antigravity's PreToolUse payload: camelCase, with the
// tool call nested one level down.
type antigravityInput struct {
	HookEventName  string `json:"hookEventName"`
	ConversationID string `json:"conversationId"`
	CWD            string `json:"cwd"`
	ToolCall       struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

// Parse decodes a raw hook payload and normalizes it for the given agent.
func Parse(agent string, raw []byte) (action.Action, error) {
	var in HookInput
	if agent == "antigravity" {
		var ag antigravityInput
		if err := json.Unmarshal(raw, &ag); err != nil {
			return action.Action{}, fmt.Errorf("decode hook input: %w", err)
		}
		in = HookInput{
			HookEventName: ag.HookEventName,
			SessionID:     ag.ConversationID,
			ToolName:      ag.ToolCall.Name,
			ToolInput:     ag.ToolCall.Args,
			CWD:           ag.CWD,
		}
	} else if err := json.Unmarshal(raw, &in); err != nil {
		return action.Action{}, fmt.Errorf("decode hook input: %w", err)
	}
	if in.ToolName == "" {
		return action.Action{}, fmt.Errorf("hook input has no tool name")
	}
	return Normalize(agent, in), nil
}

// Argument names the agents use for the same idea.
var (
	commandKeys = []string{"command", "cmd", "CommandLine"}
	pathKeys    = []string{"file_path", "path", "Path", "notebook_path"}
	readKeys    = []string{"file_path", "path", "Path", "pattern"} // glob and grep also carry a pattern
	urlKeys     = []string{"url", "query"}
)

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
	// Kiro and Antigravity use mcp_<server>_<tool>, older Kiro used @<server>/<tool>.
	if server, tool, ok := splitMCPName(in.ToolName); ok {
		a.Kind, a.Server, a.Tool = action.MCPCall, server, tool
		return a
	}

	name := strings.ToLower(in.ToolName)

	// Antigravity's lazy MCP: the real server and tool are arguments.
	if name == "call_mcp_tool" {
		server, tool := str(in.ToolInput, "ServerName"), str(in.ToolInput, "ToolName")
		if server != "" && tool != "" {
			a.Kind, a.Server, a.Tool = action.MCPCall, server, tool
			if args, ok := in.ToolInput["Arguments"].(map[string]any); ok {
				a.Args = args
			}
			return a
		}
	}

	switch name {
	case "bash", "powershell", "shell", "exec_command", "execute_bash", "execute_pwsh", "run_command", "local_shell":
		a.Kind = action.ShellExec
		a.Command = str(in.ToolInput, commandKeys...)
	case "write", "edit", "multiedit", "notebookedit", "apply_patch",
		"fs_write", "fs_append", "str_replace", "delete_file", "write_file", "edit_file":
		a.Kind = action.FileWrite
		a.Path = slashPath(str(in.ToolInput, pathKeys...))
	case "read", "glob", "grep", "ls", "fs_read",
		"read_file", "list_directory", "file_search", "grep_search":
		a.Kind = action.FileRead
		a.Path = slashPath(str(in.ToolInput, readKeys...))
	case "webfetch", "websearch", "web_fetch", "web_search", "remote_web_search", "search_web":
		a.Kind = action.WebFetch
		a.URL = str(in.ToolInput, urlKeys...)
	default:
		// Unknown tool. If it carries a command it is almost certainly a shell,
		// so judge it as one instead of letting a new name bypass the rules.
		if cmd := str(in.ToolInput, commandKeys...); cmd != "" {
			a.Kind, a.Command = action.ShellExec, cmd
		} else {
			a.Kind = action.Other
		}
	}
	return a
}

// splitMCPName recognizes the MCP naming schemes. For the single underscore
// form (mcp_server_tool) the server is everything before the first
// underscore, so a server name that itself contains one is split wrongly.
func splitMCPName(name string) (server, tool string, ok bool) {
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		server, tool, ok = strings.Cut(rest, "__")
		return server, tool, ok && server != "" && tool != ""
	}
	if rest, found := strings.CutPrefix(name, "mcp_"); found {
		server, tool, ok = strings.Cut(rest, "_")
		return server, tool, ok && server != "" && tool != ""
	}
	if rest, found := strings.CutPrefix(name, "@"); found {
		server, tool, ok = strings.Cut(rest, "/")
		return server, tool, ok && server != "" && tool != ""
	}
	return "", "", false
}

// slashPath turns Windows backslashes into forward slashes so one set of path
// rules (like */.ssh/*) works on every OS.
func slashPath(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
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
