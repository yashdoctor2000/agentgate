package adapters

import (
	"testing"

	"agentgate/internal/action"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name, agent, raw string
		kind             action.Kind
		check            func(action.Action) bool
	}{
		{
			"claude bash", "claude",
			`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls -la"}}`,
			action.ShellExec, func(a action.Action) bool { return a.Command == "ls -la" && a.SessionID == "s1" },
		},
		{
			"claude edit", "claude",
			`{"tool_name":"Edit","tool_input":{"file_path":"/repo/main.go"}}`,
			action.FileWrite, func(a action.Action) bool { return a.Path == "/repo/main.go" },
		},
		{
			"claude mcp", "claude",
			`{"tool_name":"mcp__splitwise__delete_expense","tool_input":{"id":42}}`,
			action.MCPCall, func(a action.Action) bool { return a.Server == "splitwise" && a.Tool == "delete_expense" },
		},
		{
			"claude web fetch", "claude",
			`{"tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}`,
			action.WebFetch, func(a action.Action) bool { return a.URL == "https://example.com" },
		},
		{
			"codex apply_patch", "codex",
			`{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch"}}`,
			action.FileWrite, func(a action.Action) bool { return a.Tool == "apply_patch" },
		},
		{
			"kiro shell", "kiro",
			`{"tool_name":"execute_bash","tool_input":{"command":"npm test"}}`,
			action.ShellExec, func(a action.Action) bool { return a.Command == "npm test" },
		},
		{
			// Real payload shape seen from Kiro CLI on Windows (curl.exe, since
			// plain curl is an alias for Invoke-WebRequest in PowerShell).
			"kiro powershell", "kiro",
			`{"tool_name":"execute_pwsh","session_id":"sess_1","tool_input":{"command":"curl.exe -s https://example.com","cwd":null}}`,
			action.ShellExec, func(a action.Action) bool { return a.Command == "curl.exe -s https://example.com" },
		},
		{
			"claude powershell", "claude",
			`{"tool_name":"PowerShell","tool_input":{"command":"Get-ChildItem"}}`,
			action.ShellExec, func(a action.Action) bool { return a.Command == "Get-ChildItem" },
		},
		{
			"kiro mcp", "kiro",
			`{"tool_name":"@github/create_issue","tool_input":{}}`,
			action.MCPCall, func(a action.Action) bool { return a.Server == "github" && a.Tool == "create_issue" },
		},
		{
			"unknown tool", "claude",
			`{"tool_name":"TodoWrite","tool_input":{}}`,
			action.Other, func(a action.Action) bool { return a.SessionID == "claude:unknown" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := Parse(tt.agent, []byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if a.Kind != tt.kind || !tt.check(a) {
				t.Fatalf("unexpected action: %+v", a)
			}
		})
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	for _, raw := range []string{``, `not json`, `{"tool_input":{}}`} {
		if _, err := Parse("claude", []byte(raw)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", raw)
		}
	}
}
