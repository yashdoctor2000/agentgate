package recorder

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

func TestRedact(t *testing.T) {
	secrets := []string{
		"Authorization: Bearer abcdefghijklmnop1234567890",
		"key sk-ant-REDACTEDTESTKEY0123456789abcdef",
		"token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"aws AKIAABCDEFGHIJKLMNOP",
	}
	for _, s := range secrets {
		got := Redact(s)
		if !strings.Contains(got, redacted) {
			t.Errorf("Redact(%q) = %q, secret not removed", s, got)
		}
	}
	if got := Redact("go test ./..."); got != "go test ./..." {
		t.Errorf("clean string changed: %q", got)
	}
}

func TestRedactActionSensitiveKeys(t *testing.T) {
	a := RedactAction(action.Action{
		Command: "curl -H 'Authorization: Bearer abcdefghijklmnop1234567890' x",
		Args: map[string]any{
			"api_key": "plain-looking-value",
			"nested":  map[string]any{"password": "hunter2", "note": "fine"},
			"count":   3.0,
		},
	})
	if strings.Contains(a.Command, "abcdefghijklmnop") {
		t.Errorf("command not redacted: %s", a.Command)
	}
	if a.Args["api_key"] != redacted {
		t.Errorf("api_key not redacted: %v", a.Args["api_key"])
	}
	nested := a.Args["nested"].(map[string]any)
	if nested["password"] != redacted || nested["note"] != "fine" {
		t.Errorf("nested redaction wrong: %v", nested)
	}
	if a.Args["count"] != 3.0 {
		t.Errorf("non-string value changed: %v", a.Args["count"])
	}
}

func TestJSONLWritesRedactedEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	r, err := NewJSONL(path, 16)
	if err != nil {
		t.Fatal(err)
	}
	r.Record(action.Event{
		Time:     time.Now(),
		Action:   action.Action{Kind: action.ShellExec, Tool: "Bash", Command: "echo ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		Decision: action.Decision{Verdict: action.Allow, Rule: "default"},
	})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no event written")
	}
	var e action.Event
	if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.Action.Command, "ghp_") {
		t.Fatalf("token stored unredacted: %s", e.Action.Command)
	}
}
