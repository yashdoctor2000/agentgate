package hookout

import (
	"encoding/json"
	"testing"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

func TestClaudeOutput(t *testing.T) {
	for _, v := range []action.Verdict{action.Allow, action.Ask, action.Deny} {
		r := For("claude", action.Decision{Verdict: v, Rule: "r"})
		if r.ExitCode != 0 {
			t.Fatalf("%s: exit %d, want 0", v, r.ExitCode)
		}
		var out struct {
			HookSpecificOutput struct {
				PermissionDecision string `json:"permissionDecision"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal([]byte(r.Stdout), &out); err != nil {
			t.Fatal(err)
		}
		if out.HookSpecificOutput.PermissionDecision != string(v) {
			t.Fatalf("got %q, want %q", out.HookSpecificOutput.PermissionDecision, v)
		}
	}
}

func TestExitCodeAgents(t *testing.T) {
	tests := []struct {
		agent string
		v     action.Verdict
		exit  int
	}{
		{"codex", action.Allow, 0},
		{"codex", action.Ask, 0}, // defers to Codex's own approval policy
		{"codex", action.Deny, 2},
		{"kiro", action.Allow, 0},
		{"kiro", action.Ask, 2},
		{"kiro", action.Deny, 2},
	}
	for _, tt := range tests {
		if r := For(tt.agent, action.Decision{Verdict: tt.v, Rule: "r"}); r.ExitCode != tt.exit {
			t.Errorf("%s/%s: exit %d, want %d", tt.agent, tt.v, r.ExitCode, tt.exit)
		}
	}
}
