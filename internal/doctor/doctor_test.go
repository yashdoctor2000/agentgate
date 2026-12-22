package doctor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentgate/internal/store"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeHook creates an empty file with the hook program's name.
func fakeHook(t *testing.T) (dir, path string) {
	dir = t.TempDir()
	path = filepath.Join(dir, hookName())
	write(t, path, "x")
	return dir, path
}

func run(t *testing.T, o Options) (string, int) {
	t.Helper()
	var buf bytes.Buffer
	n := Run(&buf, o)
	return buf.String(), n
}

func TestCleanSetup(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	exeDir, hook := fakeHook(t)
	write(t, filepath.Join(cwd, ".claude", "settings.json"),
		`{"hooks":{"PreToolUse":[{"hooks":[{"command":"`+filepath.ToSlash(hook)+` --agent claude"}]}]}}`)

	out, fails := run(t, Options{Home: home, CWD: cwd, ExeDir: exeDir})
	if fails != 0 {
		t.Fatalf("want no failures, got %d:\n%s", fails, out)
	}
	for _, want := range []string{"policy: built-in default", "does not exist yet", "Claude Code: hook configured", "Kiro: no agentgate hook", "No problems found"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestHookPathMissingFails(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	exeDir, _ := fakeHook(t)
	write(t, filepath.Join(cwd, ".kiro", "hooks", "a.json"),
		`{"hooks":[{"action":{"command":"/no/such/dir/agentgate-hook --agent kiro"}}]}`)

	out, fails := run(t, Options{Home: home, CWD: cwd, ExeDir: exeDir})
	if fails != 1 || !strings.Contains(out, "Kiro:") || !strings.Contains(out, "does not exist") {
		t.Errorf("want one Kiro failure, got %d:\n%s", fails, out)
	}
}

func TestBackslashesInClaudePathWarn(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	exeDir, hook := fakeHook(t)
	// JSON writes a backslash as two. On Linux a backslash is a legal file
	// name character, so make a real file whose name contains one; on Windows
	// the real path already has backslashes.
	odd := filepath.Join(exeDir, `back\slash`) + hookName()
	write(t, odd, "x")
	if filepath.Separator == '\\' {
		odd = hook // on Windows the real separator is already a backslash
	}
	write(t, filepath.Join(cwd, ".claude", "settings.json"),
		`{"command":"`+strings.ReplaceAll(odd, `\`, `\\`)+` --agent claude"}`)

	out, fails := run(t, Options{Home: home, CWD: cwd, ExeDir: exeDir})
	if fails != 0 {
		t.Fatalf("a warning is not a failure, got %d:\n%s", fails, out)
	}
	if !strings.Contains(out, "[warn]") || !strings.Contains(out, "forward slashes") {
		t.Errorf("want a backslash warning:\n%s", out)
	}
}

func TestBrokenPolicyFails(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	exeDir, _ := fakeHook(t)
	bad := filepath.Join(home, "bad.json")
	write(t, bad, "{not json")

	out, fails := run(t, Options{Home: home, CWD: cwd, ExeDir: exeDir, PolicyPath: bad})
	if fails != 1 || !strings.Contains(out, "policy:") {
		t.Errorf("want one policy failure, got %d:\n%s", fails, out)
	}
}

func TestMissingHookProgramFails(t *testing.T) {
	t.Setenv("PATH", "") // nothing on PATH either
	out, fails := run(t, Options{Home: t.TempDir(), CWD: t.TempDir(), ExeDir: t.TempDir()})
	if fails != 1 || !strings.Contains(out, "hook program:") {
		t.Errorf("want one hook program failure, got %d:\n%s", fails, out)
	}
}

func TestExistingDatabaseIsCounted(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	exeDir, _ := fakeHook(t)
	db := filepath.Join(home, ".agentgate", "agentgate.db")
	// Create it the same way a hook call would.
	// (store.Open creates the file and tables.)
	openAndClose(t, db)

	out, fails := run(t, Options{Home: home, CWD: cwd, ExeDir: exeDir})
	if fails != 0 || !strings.Contains(out, "0 events, 0 tainted sessions") {
		t.Errorf("want a counted database, got %d:\n%s", fails, out)
	}
}

func openAndClose(t *testing.T, path string) {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
}
