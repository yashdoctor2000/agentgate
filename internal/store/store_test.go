package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentgate/internal/action"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sub", "agentgate.db") // sub: Open must create it
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestTaintIsPerSession(t *testing.T) {
	s, _ := open(t)
	if s.Tainted("a") {
		t.Fatal("new session should be clean")
	}
	s.MarkTainted("a")
	s.MarkTainted("a") // twice is fine
	if !s.Tainted("a") {
		t.Error("a should be tainted")
	}
	if s.Tainted("b") {
		t.Error("b should stay clean")
	}
	if s.Err() != nil {
		t.Errorf("unexpected error: %v", s.Err())
	}
}

// This is the point of SQLite: a second process (the next hook call) sees
// what the first one wrote.
func TestTaintSurvivesReopen(t *testing.T) {
	s, path := open(t)
	s.MarkTainted("kiro:unknown")
	s.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if !s2.Tainted("kiro:unknown") {
		t.Error("taint was lost after reopening the database")
	}
}

func TestRecordAndRecent(t *testing.T) {
	s, _ := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, tool := range []string{"Read", "Bash"} {
		s.Record(action.Event{
			Time:     base.Add(time.Duration(i) * time.Second),
			Action:   action.Action{Agent: "claude", SessionID: "s1", Kind: action.ShellExec, Tool: tool},
			Decision: action.Decision{Verdict: action.Ask, Rule: "r", Reason: "why", Tainted: i == 1},
		})
	}
	got, err := s.Recent(Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 events, got %d", len(got))
	}
	if got[0].Tool != "Bash" || !got[0].Tainted || got[0].Verdict != "ask" {
		t.Errorf("newest first expected, got %+v", got[0])
	}
	if !got[1].Time.Equal(base) {
		t.Errorf("time round trip: %v", got[1].Time)
	}
	if got, _ := s.Recent(Filter{Limit: 1}); len(got) != 1 {
		t.Errorf("limit not applied: %d", len(got))
	}
}

func TestRecordRedactsSecrets(t *testing.T) {
	s, _ := open(t)
	s.Record(action.Event{
		Time: time.Now(),
		Action: action.Action{
			Agent: "claude", SessionID: "s", Kind: action.ShellExec, Tool: "Bash",
			Args: map[string]any{"api_key": "sk-supersecret-123"},
		},
		Decision: action.Decision{Verdict: action.Allow},
	})
	got, _ := s.Recent(Filter{Limit: 1})
	if len(got) != 1 {
		t.Fatal("no event")
	}
	if strings.Contains(got[0].Action, "sk-supersecret-123") {
		t.Errorf("secret reached the database: %s", got[0].Action)
	}
}

func TestFailsClosedWhenDatabaseBroken(t *testing.T) {
	s, _ := open(t)
	s.Close() // every query now fails
	if !s.Tainted("x") {
		t.Error("an unreadable database must read as tainted, not clean")
	}
	if s.Err() == nil {
		t.Error("the failure should be reported through Err")
	}
}

func TestRecentFiltersAndCounts(t *testing.T) {
	s, _ := open(t)
	add := func(session string, v action.Verdict) {
		s.Record(action.Event{
			Time:     time.Now(),
			Action:   action.Action{Agent: "claude", SessionID: session, Kind: action.ShellExec, Tool: "Bash"},
			Decision: action.Decision{Verdict: v},
		})
	}
	add("a", action.Allow)
	add("a", action.Ask)
	add("b", action.Deny)
	s.MarkTainted("a")

	if got, _ := s.Recent(Filter{OnlyBlocked: true}); len(got) != 2 {
		t.Errorf("OnlyBlocked: want 2, got %d", len(got))
	}
	if got, _ := s.Recent(Filter{Session: "a"}); len(got) != 2 {
		t.Errorf("Session a: want 2, got %d", len(got))
	}
	if got, _ := s.Recent(Filter{Session: "a", OnlyBlocked: true}); len(got) != 1 {
		t.Errorf("both filters: want 1, got %d", len(got))
	}
	events, tainted, err := s.Counts()
	if err != nil || events != 3 || tainted != 1 {
		t.Errorf("Counts = %d, %d, %v; want 3, 1, nil", events, tainted, err)
	}
}
