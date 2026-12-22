package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"agentgate/internal/store"
)

func ev(verdict, rule, actionJSON string, tainted bool) store.Event {
	return store.Event{
		Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Agent: "kiro",
		Verdict: verdict, Rule: rule, Tainted: tainted, Action: actionJSON, Tool: "t",
	}
}

func TestWriteLogOldestFirst(t *testing.T) {
	newest := ev("ask", "taint", `{"command":"curl.exe -s https://example.com"}`, true)
	oldest := ev("allow", "default", `{"path":"/tmp/a.txt"}`, false)
	var buf bytes.Buffer
	if err := WriteLog(&buf, []store.Event{newest, oldest}, time.UTC); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "VERDICT") || !strings.Contains(out, "ASK") || !strings.Contains(out, "ALLOW") {
		t.Errorf("missing columns or verdicts:\n%s", out)
	}
	if strings.Index(out, "/tmp/a.txt") > strings.Index(out, "curl.exe") {
		t.Errorf("oldest call should be printed first:\n%s", out)
	}
	if !strings.Contains(out, "2026-01-02 03:04:05") {
		t.Errorf("time not shown:\n%s", out)
	}
}

func TestWriteLogEmpty(t *testing.T) {
	var buf bytes.Buffer
	WriteLog(&buf, nil, time.UTC)
	if !strings.Contains(buf.String(), "No events yet") {
		t.Errorf("got %q", buf.String())
	}
}

func TestSummary(t *testing.T) {
	cases := map[string]string{
		`{"command":"git   push\n--force"}`:              "git push --force",
		`{"url":"https://example.com"}`:                  "https://example.com",
		`{"server":"splitwise","tool":"del"}`:            "splitwise/del",
		`{"tool":"Task"}`:                                "Task",
		`not json`:                                       "t", // falls back to the stored tool name
		`{"command":"` + strings.Repeat("a", 100) + `"}`: strings.Repeat("a", 67) + "...",
	}
	for in, want := range cases {
		if got := Summary(ev("allow", "r", in, false)); got != want {
			t.Errorf("Summary(%q) = %q, want %q", in, got, want)
		}
	}
}
