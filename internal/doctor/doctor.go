// Package doctor checks that agentgate is set up and says what is wrong.
//
// It only reads. The one thing it may touch is the database, and only if the
// file already exists.
package doctor

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"agentgate/internal/local"
	"agentgate/internal/store"
)

// Options says where to look. Empty paths use the defaults.
type Options struct {
	Home       string // user home directory
	CWD        string // current project directory
	ExeDir     string // folder of the running agentgate binary
	PolicyPath string
	DBPath     string
}

type level int

const (
	info level = iota
	ok
	warn
	fail
)

type report struct {
	w     io.Writer
	fails int
}

func (r *report) line(l level, format string, args ...any) {
	tag := map[level]string{info: "[ -- ]", ok: "[ ok ]", warn: "[warn]", fail: "[FAIL]"}[l]
	if l == fail {
		r.fails++
	}
	fmt.Fprintf(r.w, "%s %s\n", tag, fmt.Sprintf(format, args...))
}

// Run prints the checks and returns how many failed.
func Run(w io.Writer, o Options) int {
	r := &report{w: w}
	fmt.Fprintln(w, "agentgate doctor")
	r.checkPolicy(o)
	r.checkDatabase(o)
	hook := r.checkHookBinary(o)
	r.checkAgents(o, hook)

	fmt.Fprintln(w)
	if r.fails == 0 {
		fmt.Fprintln(w, "No problems found.")
	} else {
		fmt.Fprintf(w, "%d problem(s) found. Fix the [FAIL] lines first.\n", r.fails)
	}
	return r.fails
}

func (r *report) checkPolicy(o Options) {
	p, source, err := local.LoadPolicy(o.PolicyPath)
	if err != nil {
		r.line(fail, "policy: %v", err)
		return
	}
	r.line(ok, "policy: %s (%d rules, %d taint sources, %d taint sinks)",
		source, len(p.Rules), len(p.Taint.Sources), len(p.Taint.Sinks))
}

func (r *report) checkDatabase(o Options) {
	path := o.DBPath
	if path == "" {
		path = filepath.Join(o.Home, ".agentgate", "agentgate.db")
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		r.line(info, "database: %s does not exist yet (created on the first hook call)", path)
		return
	}
	st, err := store.Open(path)
	if err != nil {
		r.line(fail, "database: cannot open %s: %v", path, err)
		return
	}
	defer st.Close()
	events, tainted, err := st.Counts()
	if err != nil {
		r.line(fail, "database: cannot read %s: %v", path, err)
		return
	}
	r.line(ok, "database: %s (%d events, %d tainted sessions)", path, events, tainted)
}

func hookName() string {
	if runtime.GOOS == "windows" {
		return "agentgate-hook.exe"
	}
	return "agentgate-hook"
}

// checkHookBinary looks next to agentgate itself, then on PATH.
func (r *report) checkHookBinary(o Options) string {
	if o.ExeDir != "" {
		p := filepath.Join(o.ExeDir, hookName())
		if _, err := os.Stat(p); err == nil {
			r.line(ok, "hook program: %s", p)
			return p
		}
	}
	if p, err := exec.LookPath(hookName()); err == nil {
		r.line(ok, "hook program: %s (on PATH)", p)
		return p
	}
	r.line(fail, "hook program: %s not found next to agentgate or on PATH", hookName())
	return ""
}

type agentFiles struct {
	name  string
	globs []string
	// forwardSlashes marks agents whose hooks run through a shell that eats backslashes.
	forwardSlashes bool
}

func (r *report) checkAgents(o Options, hook string) {
	agents := []agentFiles{
		{"Claude Code", []string{
			filepath.Join(o.Home, ".claude", "settings.json"),
			filepath.Join(o.CWD, ".claude", "settings.json"),
			filepath.Join(o.CWD, ".claude", "settings.local.json"),
		}, true},
		{"Kiro", []string{
			filepath.Join(o.Home, ".kiro", "hooks", "*.json"),
			filepath.Join(o.CWD, ".kiro", "hooks", "*.json"),
		}, false},
		{"Antigravity", []string{
			filepath.Join(o.CWD, ".agents", "hooks.json"),
			filepath.Join(o.Home, ".gemini", "config", "hooks.json"),
		}, false},
	}
	for _, a := range agents {
		found := false
		for _, g := range a.globs {
			files, _ := filepath.Glob(g)
			for _, f := range files {
				if r.checkConfigFile(a, f) {
					found = true
				}
			}
		}
		if !found {
			r.line(info, "%s: no agentgate hook found here (fine if you don't use it)", a.name)
		}
	}
}

// hookPath finds the agentgate-hook path inside a config file's text.
var hookPath = regexp.MustCompile(`[^"'\s]*agentgate-hook(?:\.exe)?`)

// checkConfigFile reports on one config file and says whether it has an agentgate hook.
func (r *report) checkConfigFile(a agentFiles, file string) bool {
	raw, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	m := hookPath.FindString(string(raw))
	if m == "" {
		return false
	}
	// In JSON a backslash is written as two; undo that to see the real path.
	cmd := strings.ReplaceAll(m, `\\`, `\`)

	switch {
	case strings.ContainsAny(cmd, `/\`):
		if _, err := os.Stat(cmd); err != nil {
			if _, err2 := os.Stat(cmd + ".exe"); err2 != nil {
				r.line(fail, "%s: %s runs %s, which does not exist", a.name, file, cmd)
				return true
			}
		}
	default:
		if _, err := exec.LookPath(cmd); err != nil {
			r.line(fail, "%s: %s runs %q, which is not on PATH", a.name, file, cmd)
			return true
		}
	}
	if a.forwardSlashes && strings.Contains(cmd, `\`) {
		r.line(warn, "%s: %s uses backslashes in the hook path. Use forward slashes (C:/path/agentgate-hook.exe), or the shell strips them", a.name, file)
		return true
	}
	r.line(ok, "%s: hook configured in %s", a.name, file)
	return true
}
