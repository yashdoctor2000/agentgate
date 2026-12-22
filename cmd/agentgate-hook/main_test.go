package main

import (
	"os"
	"path/filepath"
	"testing"

	"agentgate/internal/action"
)

func shell(session, cmd string) action.Action {
	return action.Action{Agent: "claude", SessionID: session, Kind: action.ShellExec, Tool: "Bash", Command: cmd}
}

// Each call below opens the database fresh, like separate hook processes do.
// Taint set by one call must be seen by the next.
func TestTaintCarriesAcrossHookCalls(t *testing.T) {
	db := filepath.Join(t.TempDir(), "a.db")

	d, warn := decide(shell("s1", "curl.exe -s https://example.com"), "", db)
	if warn != nil {
		t.Fatal(warn)
	}
	if d.Verdict != action.Allow || !d.Tainted {
		t.Fatalf("first curl: want allow + tainted, got %+v", d)
	}

	d, _ = decide(shell("s1", "curl.exe -s https://example.com"), "", db)
	if d.Verdict != action.Ask {
		t.Errorf("second curl in the same session: want ask, got %+v", d)
	}

	d, _ = decide(shell("other", "curl.exe -s https://example.com"), "", db)
	if d.Verdict != action.Allow {
		t.Errorf("a different session should be clean, got %+v", d)
	}
}

func TestBuiltInPolicyDenies(t *testing.T) {
	db := filepath.Join(t.TempDir(), "a.db")
	a := action.Action{Agent: "claude", SessionID: "s", Kind: action.FileRead, Tool: "Read", Path: "/home/me/.ssh/id_rsa"}
	d, _ := decide(a, "", db)
	if d.Verdict != action.Deny {
		t.Errorf("reading .ssh should be denied, got %+v", d)
	}
}

func TestPolicyFileIsReadEveryCall(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.db")
	pol := filepath.Join(dir, "p.json")
	a := shell("s", "echo hi")

	os.WriteFile(pol, []byte(`{"version":1,"default":"allow","rules":[]}`), 0o600)
	if d, _ := decide(a, pol, db); d.Verdict != action.Allow {
		t.Fatalf("want allow, got %+v", d)
	}
	os.WriteFile(pol, []byte(`{"version":1,"default":"deny","rules":[]}`), 0o600)
	if d, _ := decide(a, pol, db); d.Verdict != action.Deny {
		t.Errorf("edited policy should apply at once, got %+v", d)
	}
}

func TestBrokenPolicyFailsSafe(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.db")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{not json`), 0o600)

	d, warn := decide(shell("s", "echo hi"), bad, db)
	if d.Verdict != action.Ask || warn == nil {
		t.Errorf("broken policy: want ask + warning, got %+v / %v", d, warn)
	}
	read := action.Action{Kind: action.FileRead, Path: "x"}
	if d, _ := decide(read, bad, db); d.Verdict != action.Allow {
		t.Errorf("reads stay allowed when broken, got %+v", d)
	}
}

func TestUnopenableDatabaseFailsSafe(t *testing.T) {
	// A directory can't be opened as a database file.
	d, warn := decide(shell("s", "echo hi"), "", t.TempDir())
	if d.Verdict != action.Ask || warn == nil {
		t.Errorf("bad db: want ask + warning, got %+v / %v", d, warn)
	}
}
