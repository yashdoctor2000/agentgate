package redact

import (
	"strings"
	"testing"

	"agentgate/internal/action"
)

func TestString(t *testing.T) {
	secrets := []string{
		"Authorization: Bearer abcdefghijklmnop1234567890",
		"key sk-ant-REDACTEDTESTKEY0123456789abcdef",
		"token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"aws AKIAABCDEFGHIJKLMNOP",
	}
	for _, s := range secrets {
		got := String(s)
		if !strings.Contains(got, redacted) {
			t.Errorf("String(%q) = %q, secret not removed", s, got)
		}
	}
	if got := String("go test ./..."); got != "go test ./..." {
		t.Errorf("clean string changed: %q", got)
	}
}

func TestActionSensitiveKeys(t *testing.T) {
	a := Action(action.Action{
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
