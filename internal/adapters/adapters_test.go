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
			"windows path uses forward slashes", "kiro",
			`{"tool_name":"read_file","tool_input":{"path":"C:\\Users\\x\\.ssh\\id_rsa"}}`,
			action.FileRead, func(a action.Action) bool { return a.Path == "C:/Users/x/.ssh/id_rsa" },
		},
		{
			"kiro fs_write", "kiro",
			`{"tool_name":"fs_write","tool_input":{"path":"/repo/a.txt"}}`,
			action.FileWrite, func(a action.Action) bool { return a.Path == "/repo/a.txt" },
		},
		{
			"kiro str_replace", "kiro",
			`{"tool_name":"str_replace","tool_input":{"path":"/repo/.env"}}`,
			action.FileWrite, func(a action.Action) bool { return a.Path == "/repo/.env" },
		},
		{
			"kiro list_directory", "kiro",
			`{"tool_name":"list_directory","tool_input":{"path":"/repo"}}`,
			action.FileRead, func(a action.Action) bool { return a.Path == "/repo" },
		},
		{
			"kiro web_fetch", "kiro",
			`{"tool_name":"web_fetch","tool_input":{"mode":"truncated","url":"https://example.com"}}`,
			action.WebFetch, func(a action.Action) bool { return a.URL == "https://example.com" },
		},
		{
			"kiro web search", "kiro",
			`{"tool_name":"remote_web_search","tool_input":{"query":"go slices"}}`,
			action.WebFetch, func(a action.Action) bool { return a.URL == "go slices" },
		},
		{
			"kiro mcp single underscore", "kiro",
			`{"tool_name":"mcp_postgres_query","tool_input":{"sql":"select 1"}}`,
			action.MCPCall, func(a action.Action) bool { return a.Server == "postgres" && a.Tool == "query" },
		},
		{
			"antigravity run_command", "antigravity",
			`{"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"npm test","WaitMsBeforeAsync":5000}},"hookEventName":"PreToolUse","cwd":"/w","conversationId":"conv-1"}`,
			action.ShellExec, func(a action.Action) bool {
				return a.Command == "npm test" && a.SessionID == "conv-1" && a.CWD == "/w" && a.Tool == "run_command"
			},
		},
		{
			"antigravity read_file", "antigravity",
			`{"toolCall":{"name":"read_file","args":{"Path":"C:\\Users\\x\\.ssh\\id_rsa"}},"conversationId":"c"}`,
			action.FileRead, func(a action.Action) bool { return a.Path == "C:/Users/x/.ssh/id_rsa" },
		},
		{
			"antigravity write_file", "antigravity",
			`{"toolCall":{"name":"write_file","args":{"Path":"/repo/.env","Content":"x"}},"conversationId":"c"}`,
			action.FileWrite, func(a action.Action) bool { return a.Path == "/repo/.env" },
		},
		{
			"antigravity edit_file", "antigravity",
			`{"toolCall":{"name":"edit_file","args":{"Path":"/repo/a.go","Target":"a","Replacement":"b"}},"conversationId":"c"}`,
			action.FileWrite, func(a action.Action) bool { return a.Path == "/repo/a.go" },
		},
		{
			"antigravity search_web", "antigravity",
			`{"toolCall":{"name":"search_web","args":{"query":"agentgate"}},"conversationId":"c"}`,
			action.WebFetch, func(a action.Action) bool { return a.URL == "agentgate" },
		},
		{
			"antigravity lazy mcp", "antigravity",
			`{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"github","ToolName":"create_issue","Arguments":{"title":"t"}}},"conversationId":"c"}`,
			action.MCPCall, func(a action.Action) bool {
				return a.Server == "github" && a.Tool == "create_issue" && a.Args["title"] == "t"
			},
		},
		{
			"antigravity eager mcp", "antigravity",
			`{"toolCall":{"name":"mcp_github_create_issue","args":{}},"conversationId":"c"}`,
			action.MCPCall, func(a action.Action) bool { return a.Server == "github" && a.Tool == "create_issue" },
		},
		{
			"claude glob", "claude",
			`{"tool_name":"Glob","tool_input":{"pattern":"**/*.env","path":"C:\\repo"}}`,
			action.FileRead, func(a action.Action) bool { return a.Path == "C:/repo" },
		},
		{
			"unknown tool with a command is a shell", "kiro",
			`{"tool_name":"brand_new_shell","tool_input":{"command":"curl.exe https://example.com"}}`,
			action.ShellExec, func(a action.Action) bool { return a.Command == "curl.exe https://example.com" },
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
