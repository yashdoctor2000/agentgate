package mcpproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

type fakeDecider struct{ deny map[string]bool }

func (f fakeDecider) Decide(_ context.Context, a action.Action) (action.Decision, error) {
	if f.deny[a.Tool] {
		return action.Decision{Verdict: action.Deny, Rule: "test", Reason: "nope"}, nil
	}
	return action.Decision{Verdict: action.Allow, Rule: "default"}, nil
}

// `cat` stands in for an MCP server: it echoes every forwarded line back,
// so forwarded requests show up in the output and blocked ones don't.
func TestProxyBlocksDeniedToolCalls(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("cat not available")
	}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_expenses","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_expense","arguments":{"id":7}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	p := &Proxy{Server: "splitwise", SessionID: "t", Decider: fakeDecider{deny: map[string]bool{"delete_expense": true}}}
	if err := p.Run(context.Background(), exec.Command("cat"), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}

	var forwarded, blocked []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad output line %q: %v", line, err)
		}
		id := string(mustJSON(m["id"]))
		if _, isErr := m["error"]; isErr {
			blocked = append(blocked, id)
		} else {
			forwarded = append(forwarded, id)
		}
	}
	if strings.Join(blocked, ",") != "3" {
		t.Fatalf("blocked ids = %v, want [3]", blocked)
	}
	if len(forwarded) != 2 {
		t.Fatalf("forwarded ids = %v, want 1 and 2", forwarded)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
