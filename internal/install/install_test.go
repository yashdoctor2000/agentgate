package install

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every test works inside a temp "home". Nothing here touches a real config.

func opts(t *testing.T) (Options, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return Options{Home: t.TempDir(), HookPath: "/opt/ag/agentgate-hook", Out: &out}, &out
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func parse(t *testing.T, path string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(get(t, path)), &m); err != nil {
		t.Fatalf("%s is not valid JSON: %v", path, err)
	}
	return m
}

func TestClaudeInstallCreatesFile(t *testing.T) {
	o, _ := opts(t)
	if err := Install(o, "claude"); err != nil {
		t.Fatal(err)
	}
	f := o.path(".claude", "settings.json")
	if !strings.Contains(get(t, f), "/opt/ag/agentgate-hook --agent claude") {
		t.Errorf("hook command missing:\n%s", get(t, f))
	}
	if exists(f + ".agentgate-backup") {
		t.Error("no backup expected for a new file")
	}
}

func TestClaudeInstallKeepsOtherSettingsAndIsIdempotent(t *testing.T) {
	o, out := opts(t)
	f := o.path(".claude", "settings.json")
	put(t, f, `{
  "model": "opus",
  "permissions": {"allow": ["Bash(ls:*)"]},
  "bigNumber": 12345678901234567890,
  "cmd": "a && b > c",
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "after"}]}]
  }
}`)
	original := get(t, f)

	if err := Install(o, "claude"); err != nil {
		t.Fatal(err)
	}
	got := get(t, f)
	for _, keep := range []string{`"model": "opus"`, `Bash(ls:*)`, `12345678901234567890`, `a && b > c`, `other-tool`, `"after"`, `agentgate-hook`} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q:\n%s", keep, got)
		}
	}
	if get(t, f+".agentgate-backup") != original {
		t.Error("backup is not the original file")
	}

	// Second run: no change, no second entry, backup untouched.
	before := got
	out.Reset()
	if err := Install(o, "claude"); err != nil {
		t.Fatal(err)
	}
	if get(t, f) != before || strings.Count(get(t, f), "agentgate-hook") != 1 {
		t.Errorf("second install changed the file:\n%s", get(t, f))
	}
	if !strings.Contains(out.String(), "already installed") {
		t.Errorf("want 'already installed', got %q", out.String())
	}
}

func TestClaudeInstallUpdatesMovedHook(t *testing.T) {
	o, _ := opts(t)
	Install(o, "claude")
	o.HookPath = "/new/place/agentgate-hook"
	if err := Install(o, "claude"); err != nil {
		t.Fatal(err)
	}
	got := get(t, o.path(".claude", "settings.json"))
	if strings.Contains(got, "/opt/ag") || strings.Count(got, "agentgate-hook") != 1 || !strings.Contains(got, "/new/place/agentgate-hook") {
		t.Errorf("path not updated in place:\n%s", got)
	}
}

func TestClaudeUninstallRemovesOnlyOurs(t *testing.T) {
	o, _ := opts(t)
	f := o.path(".claude", "settings.json")
	put(t, f, `{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"other-tool"}]}]}}`)
	Install(o, "claude")

	if err := Uninstall(o, "claude"); err != nil {
		t.Fatal(err)
	}
	got := get(t, f)
	if strings.Contains(got, "agentgate") || !strings.Contains(got, "other-tool") || !strings.Contains(got, "opus") {
		t.Errorf("uninstall should keep everything but our hook:\n%s", got)
	}
}

func TestClaudeUninstallDeletesFileWeCreated(t *testing.T) {
	o, _ := opts(t)
	Install(o, "claude")
	if err := Uninstall(o, "claude"); err != nil {
		t.Fatal(err)
	}
	if exists(o.path(".claude", "settings.json")) {
		t.Error("an empty settings file should be deleted")
	}
}

func TestBrokenJSONIsNeverTouched(t *testing.T) {
	for _, agent := range []string{"claude", "antigravity"} {
		o, _ := opts(t)
		f := o.path(".claude", "settings.json")
		if agent == "antigravity" {
			f = o.path(".gemini", "config", "hooks.json")
		}
		put(t, f, `{ this is not json`)
		if err := Install(o, agent); err == nil {
			t.Errorf("%s: want an error for unparseable config", agent)
		}
		if err := Uninstall(o, agent); err == nil {
			t.Errorf("%s uninstall: want an error for unparseable config", agent)
		}
		if get(t, f) != `{ this is not json` {
			t.Errorf("%s: file was modified", agent)
		}
	}
}

func TestWrongShapeIsNeverTouched(t *testing.T) {
	o, _ := opts(t)
	f := o.path(".claude", "settings.json")
	put(t, f, `{"hooks": "oops"}`)
	if err := Install(o, "claude"); err == nil {
		t.Error("want an error when hooks is not an object")
	}
	if get(t, f) != `{"hooks": "oops"}` {
		t.Error("file was modified")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	for _, agent := range Agents {
		o, out := opts(t)
		o.DryRun = true
		if err := Install(o, agent); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "[dry-run]") {
			t.Errorf("%s: want a dry-run message, got %q", agent, out.String())
		}
		entries, _ := os.ReadDir(o.Home)
		if len(entries) != 0 {
			t.Errorf("%s: dry run created files in home", agent)
		}
	}
}

func TestKiroInstallAndUninstall(t *testing.T) {
	o, _ := opts(t)
	other := o.path(".kiro", "hooks", "koi_security.json")
	put(t, other, `{"keep":"me"}`)

	if err := Install(o, "kiro"); err != nil {
		t.Fatal(err)
	}
	f := o.path(".kiro", "hooks", "agentgate.json")
	m := parse(t, f)
	if m["version"] != "v1" || !strings.Contains(get(t, f), "/opt/ag/agentgate-hook --agent kiro") {
		t.Errorf("unexpected kiro file:\n%s", get(t, f))
	}

	if err := Uninstall(o, "kiro"); err != nil {
		t.Fatal(err)
	}
	if exists(f) {
		t.Error("kiro file should be removed")
	}
	if get(t, other) != `{"keep":"me"}` {
		t.Error("the other Kiro hook must never change")
	}
}

func TestKiroUninstallLeavesForeignFile(t *testing.T) {
	o, _ := opts(t)
	f := o.path(".kiro", "hooks", "agentgate.json")
	put(t, f, `{"someone":"else's file"}`)
	if err := Uninstall(o, "kiro"); err != nil {
		t.Fatal(err)
	}
	if !exists(f) {
		t.Error("a file without our hook must not be deleted")
	}
}

func TestAntigravityKeepsOtherHooks(t *testing.T) {
	o, _ := opts(t)
	f := o.path(".gemini", "config", "hooks.json")
	put(t, f, `{"other":{"PreToolUse":[]}}`)

	if err := Install(o, "antigravity"); err != nil {
		t.Fatal(err)
	}
	m := parse(t, f)
	if m["other"] == nil || m["agentgate"] == nil {
		t.Fatalf("want both entries:\n%s", get(t, f))
	}

	if err := Uninstall(o, "antigravity"); err != nil {
		t.Fatal(err)
	}
	m = parse(t, f)
	if m["agentgate"] != nil || m["other"] == nil {
		t.Errorf("uninstall should remove only ours:\n%s", get(t, f))
	}
}

func TestPathWithSpacesIsQuoted(t *testing.T) {
	o, _ := opts(t)
	o.HookPath = `/Program Files/ag/agentgate-hook`
	if got := o.command("claude"); got != `"/Program Files/ag/agentgate-hook" --agent claude` {
		t.Errorf("got %s", got)
	}
}

func TestClaudeUsesForwardSlashesAntigravityKeepsNative(t *testing.T) {
	o, _ := opts(t)
	o.HookPath = `C:\tools\agentgate-hook.exe`
	if filepath.Separator == '\\' { // ToSlash only changes the real separator
		if got := o.command("claude"); !strings.HasPrefix(got, "C:/tools/") {
			t.Errorf("claude should get forward slashes: %s", got)
		}
		if got := o.command("antigravity"); !strings.HasPrefix(got, `C:\tools\`) {
			t.Errorf("antigravity should keep native slashes: %s", got)
		}
	}
}

func TestPurge(t *testing.T) {
	o, _ := opts(t)
	put(t, o.path(".agentgate", "agentgate.db"), "x")
	o.DryRun = true
	Purge(o)
	if !exists(o.path(".agentgate", "agentgate.db")) {
		t.Fatal("dry run deleted data")
	}
	o.DryRun = false
	if err := Purge(o); err != nil {
		t.Fatal(err)
	}
	if exists(o.path(".agentgate")) {
		t.Error("data folder should be gone")
	}
}

func TestUnknownAgent(t *testing.T) {
	o, _ := opts(t)
	if Install(o, "emacs") == nil || Uninstall(o, "emacs") == nil {
		t.Error("want an error for an unknown agent")
	}
}
