// Package policy decides allow / ask / deny for an Action.
//
// Evaluation:
//  1. Every rule that matches contributes its verdict; the strictest wins.
//  2. No rule matches -> the default verdict.
//  3. If the session is tainted (it already read untrusted content) and the
//     action is an outbound "sink", the taint verdict is applied on top.
//  4. If the action reads untrusted content (a "source"), the session becomes
//     tainted for every later call.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"agentgate/internal/action"
)

// Policy is the whole policy file.
type Policy struct {
	Version int            `json:"version"`
	Default action.Verdict `json:"default"`
	Rules   []Rule         `json:"rules"`
	Taint   Taint          `json:"taint"`
}

// Rule pairs a matcher with a verdict.
type Rule struct {
	Name    string         `json:"name"`
	Match   Match          `json:"match"`
	Verdict action.Verdict `json:"verdict"`
	Reason  string         `json:"reason,omitempty"`
}

// Taint configures the prompt-injection defense.
type Taint struct {
	Sources []Match        `json:"sources"` // calls that bring untrusted content in
	Sinks   []Match        `json:"sinks"`   // calls that can send data out
	Verdict action.Verdict `json:"verdict"` // applied to sinks in a tainted session
}

// Match fields are globs; "*" matches any run of characters, including "/".
// Empty fields match anything. All non-empty fields must match.
type Match struct {
	Agent   string `json:"agent,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Server  string `json:"server,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Command string `json:"command,omitempty"`
	Path    string `json:"path,omitempty"`
	URL     string `json:"url,omitempty"`
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(raw, path)
}

// Parse decodes and validates policy JSON. name is only used in error messages.
func Parse(raw []byte, name string) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", name, err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Default == "" {
		p.Default = action.Allow
	}
	if p.Taint.Verdict == "" {
		p.Taint.Verdict = action.Ask
	}
	valid := map[action.Verdict]bool{action.Allow: true, action.Ask: true, action.Deny: true}
	if !valid[p.Default] || !valid[p.Taint.Verdict] {
		return fmt.Errorf("policy: default and taint verdicts must be allow, ask or deny")
	}
	for i, r := range p.Rules {
		if !valid[r.Verdict] {
			return fmt.Errorf("policy: rule %d (%q) has invalid verdict %q", i, r.Name, r.Verdict)
		}
	}
	return nil
}

// Evaluate returns the decision for a, given whether the session is already
// tainted. It also reports whether this call taints the session.
func (p *Policy) Evaluate(a action.Action, tainted bool) (d action.Decision, taints bool) {
	d = action.Decision{Verdict: p.Default, Rule: "default"}
	matched := false
	for _, r := range p.Rules {
		if !r.Match.Matches(a) {
			continue
		}
		if !matched || r.Verdict.Severity() > d.Verdict.Severity() {
			d = action.Decision{Verdict: r.Verdict, Rule: r.Name, Reason: r.Reason}
			matched = true
		}
	}

	if tainted && anyMatch(p.Taint.Sinks, a) && p.Taint.Verdict.Severity() > d.Verdict.Severity() {
		d = action.Decision{
			Verdict: p.Taint.Verdict,
			Rule:    "taint",
			Reason:  "session read untrusted content earlier; outbound call needs review",
		}
	}

	taints = d.Verdict != action.Deny && anyMatch(p.Taint.Sources, a)
	d.Tainted = tainted || taints
	return d, taints
}

func anyMatch(ms []Match, a action.Action) bool {
	for _, m := range ms {
		if m.Matches(a) {
			return true
		}
	}
	return false
}

// Matches reports whether every non-empty field of m matches a.
func (m Match) Matches(a action.Action) bool {
	return glob(m.Agent, a.Agent) &&
		glob(m.Kind, string(a.Kind)) &&
		glob(m.Server, a.Server) &&
		glob(m.Tool, a.Tool) &&
		glob(m.Command, a.Command) &&
		glob(m.Path, a.Path) &&
		glob(m.URL, a.URL)
}

// glob matches s against pattern, where "*" matches any run of characters
// (including "/") and matching is case-insensitive. An empty pattern matches
// anything; a non-empty pattern never matches an empty value unless it is "*".
func glob(pattern, s string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}
