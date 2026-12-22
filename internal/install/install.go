// Package install adds agentgate's hook to each agent's user-level config, and
// removes it again.
//
// Rules it follows:
//   - It only ever adds, updates or removes its own entry. Everything else in
//     a config file is kept.
//   - The first time it changes an existing file it saves a copy next to it
//     (name + ".agentgate-backup") and never overwrites that copy.
//   - A file it cannot parse is left alone and reported as an error.
//   - With DryRun it prints what it would do and writes nothing.
package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// marker is how we recognise our own entries inside someone else's file.
const marker = "agentgate-hook"

// Agents lists the agents install knows about.
var Agents = []string{"claude", "kiro", "antigravity"}

// Options says what to install where.
type Options struct {
	Home     string    // user home directory
	HookPath string    // absolute path of the agentgate-hook program
	DryRun   bool      // print what would happen, change nothing
	Out      io.Writer // progress messages
}

// Install adds the hook for one agent.
func Install(o Options, agent string) error {
	switch agent {
	case "claude":
		return o.installClaude()
	case "kiro":
		return o.installKiro()
	case "antigravity":
		return o.installAntigravity()
	}
	return fmt.Errorf("unknown agent %q (use claude, kiro, antigravity or all)", agent)
}

// Uninstall removes the hook for one agent.
func Uninstall(o Options, agent string) error {
	switch agent {
	case "claude":
		return o.uninstallClaude()
	case "kiro":
		return o.uninstallKiro()
	case "antigravity":
		return o.uninstallAntigravity()
	}
	return fmt.Errorf("unknown agent %q (use claude, kiro, antigravity or all)", agent)
}

// Purge deletes agentgate's own data folder (database and policy).
func Purge(o Options) error {
	dir := filepath.Join(o.Home, ".agentgate")
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		o.say("data: %s does not exist, nothing to delete", dir)
		return nil
	}
	if o.DryRun {
		o.say("[dry-run] would delete %s", dir)
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	o.say("data: deleted %s", dir)
	return nil
}

func (o Options) say(format string, args ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, format+"\n", args...)
	}
}

// command builds the hook command line. Claude Code and Kiro want forward
// slashes (Claude runs hooks through Git Bash, which eats backslashes).
// Antigravity runs commands through cmd.exe on Windows, so it keeps native ones.
func (o Options) command(agent string) string {
	p := o.HookPath
	if agent != "antigravity" {
		p = filepath.ToSlash(p)
	}
	if strings.ContainsAny(p, " \t") {
		p = `"` + p + `"`
	}
	return p + " --agent " + agent
}

func (o Options) path(parts ...string) string {
	return filepath.Join(append([]string{o.Home}, parts...)...)
}

// ---- Claude Code: ~/.claude/settings.json ----

func (o Options) installClaude() error {
	file := o.path(".claude", "settings.json")
	m, err := readObject(file)
	if err != nil {
		return err
	}
	hooks, err := childObject(m, "hooks")
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	pre, err := childList(hooks, "PreToolUse")
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}

	cmd := o.command("claude")
	updated := false
	for _, entry := range pre {
		em, _ := entry.(map[string]any)
		inner, _ := em["hooks"].([]any)
		for _, h := range inner {
			if hm, ok := h.(map[string]any); ok && ours(hm["command"]) {
				hm["command"] = cmd
				updated = true
			}
		}
	}
	if !updated {
		pre = append(pre, map[string]any{
			"matcher": "*",
			"hooks":   []any{map[string]any{"type": "command", "command": cmd, "timeout": 10}},
		})
	}
	hooks["PreToolUse"] = pre
	m["hooks"] = hooks
	return o.commit(file, m, "Claude Code")
}

func (o Options) uninstallClaude() error {
	file := o.path(".claude", "settings.json")
	m, err := readObject(file)
	if err != nil {
		return err
	}
	hooks, _ := m["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)

	removed := false
	var keep []any
	for _, entry := range pre {
		em, ok := entry.(map[string]any)
		if !ok {
			keep = append(keep, entry)
			continue
		}
		inner, _ := em["hooks"].([]any)
		var left []any
		for _, h := range inner {
			if hm, ok := h.(map[string]any); ok && ours(hm["command"]) {
				removed = true
				continue
			}
			left = append(left, h)
		}
		if len(left) == 0 && len(inner) > 0 {
			continue // the entry only held our hook
		}
		em["hooks"] = left
		keep = append(keep, em)
	}
	if !removed {
		o.say("Claude Code: no agentgate hook in %s, nothing to remove", file)
		return nil
	}
	if len(keep) > 0 {
		hooks["PreToolUse"] = keep
	} else {
		delete(hooks, "PreToolUse")
	}
	if len(hooks) == 0 {
		delete(m, "hooks")
	}
	return o.commitOrRemove(file, m, "Claude Code")
}

// ---- Kiro: ~/.kiro/hooks/agentgate.json (a file that is entirely ours) ----

func (o Options) installKiro() error {
	file := o.path(".kiro", "hooks", "agentgate.json")
	return o.commit(file, map[string]any{
		"version": "v1",
		"hooks": []any{map[string]any{
			"name":    "agentgate",
			"trigger": "PreToolUse",
			"matcher": "*",
			"action":  map[string]any{"type": "command", "command": o.command("kiro"), "timeout": 10},
		}},
	}, "Kiro")
}

func (o Options) uninstallKiro() error {
	file := o.path(".kiro", "hooks", "agentgate.json")
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		o.say("Kiro: %s does not exist, nothing to remove", file)
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Contains(raw, []byte(marker)) {
		o.say("Kiro: %s is not an agentgate file, leaving it alone", file)
		return nil
	}
	return o.removeFile(file, "Kiro")
}

// ---- Antigravity: ~/.gemini/config/hooks.json (unverified on a real install) ----

func (o Options) installAntigravity() error {
	file := o.path(".gemini", "config", "hooks.json")
	m, err := readObject(file)
	if err != nil {
		return err
	}
	m["agentgate"] = map[string]any{
		"PreToolUse": []any{map[string]any{
			"matcher": "*",
			"hooks":   []any{map[string]any{"type": "command", "command": o.command("antigravity"), "timeout": 10}},
		}},
	}
	return o.commit(file, m, "Antigravity")
}

func (o Options) uninstallAntigravity() error {
	file := o.path(".gemini", "config", "hooks.json")
	m, err := readObject(file)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(m["agentgate"])
	if m["agentgate"] == nil || !bytes.Contains(raw, []byte(marker)) {
		o.say("Antigravity: no agentgate hook in %s, nothing to remove", file)
		return nil
	}
	delete(m, "agentgate")
	return o.commitOrRemove(file, m, "Antigravity")
}

// ---- shared helpers ----

func ours(command any) bool {
	s, _ := command.(string)
	return strings.Contains(s, marker)
}

// readObject reads a JSON object from path. A missing or empty file is an
// empty object. Anything that is not a JSON object is an error.
func readObject(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep numbers exactly as written
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, fmt.Errorf("%s is not a JSON object, not touching it (%v)", path, err)
	}
	return m, nil
}

func childObject(parent map[string]any, key string) (map[string]any, error) {
	switch v := parent[key].(type) {
	case nil:
		return map[string]any{}, nil
	case map[string]any:
		return v, nil
	}
	return nil, fmt.Errorf("%q has an unexpected shape, not touching it", key)
}

func childList(parent map[string]any, key string) ([]any, error) {
	switch v := parent[key].(type) {
	case nil:
		return nil, nil
	case []any:
		return v, nil
	}
	return nil, fmt.Errorf("%q has an unexpected shape, not touching it", key)
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep & < > as written
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// commit writes v as JSON to file, unless it is already identical.
func (o Options) commit(file string, v any, label string) error {
	data, err := encode(v)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(file)
	existed := err == nil
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	// Compare as JSON values so formatting differences don't count as changes.
	if existed && sameJSON(old, data) {
		o.say("%s: already installed in %s", label, file)
		return nil
	}
	if o.DryRun {
		o.say("[dry-run] %s: would write %s", label, file)
		return nil
	}
	if existed {
		if err := backupOnce(file, old); err != nil {
			return err
		}
	}
	if err := writeAtomic(file, data); err != nil {
		return err
	}
	o.say("%s: wrote %s", label, file)
	return nil
}

// commitOrRemove writes m, or deletes the file when nothing is left in it.
func (o Options) commitOrRemove(file string, m map[string]any, label string) error {
	if len(m) == 0 {
		return o.removeFile(file, label)
	}
	return o.commit(file, m, label)
}

func (o Options) removeFile(file, label string) error {
	if o.DryRun {
		o.say("[dry-run] %s: would delete %s", label, file)
		return nil
	}
	// No backup here: the file only held our entry, and if it existed before
	// we installed, the install step already saved the original.
	if err := os.Remove(file); err != nil {
		return err
	}
	o.say("%s: removed %s", label, file)
	return nil
}

func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

func backupName(file string) string { return file + ".agentgate-backup" }

// backupOnce keeps the first copy only, so it always holds the file as it was
// before agentgate touched it.
func backupOnce(file string, content []byte) error {
	b := backupName(file)
	if _, err := os.Stat(b); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.WriteFile(b, content, 0o600)
}

// writeAtomic writes to a temp file next to path and renames it into place,
// so a crash never leaves a half-written config.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agentgate-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
