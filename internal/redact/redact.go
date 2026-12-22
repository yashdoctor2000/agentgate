// Package redact removes secrets from actions before they are stored.
package redact

import (
	"regexp"

	"agentgate/internal/action"
)

const redacted = "[REDACTED]"

// secretPatterns catch common credential shapes before anything is stored.
// Extend this list as you find new ones; add a test for each.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]{16,}`),
	regexp.MustCompile(`sk-[A-Za-z0-9_\-]{20,}`),             // OpenAI / Anthropic style keys
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),         // GitHub tokens
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                   // AWS access key ids
	regexp.MustCompile(`xox[abpr]-[A-Za-z0-9\-]{10,}`),       // Slack tokens
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), // PEM headers
}

// sensitiveKeys are argument names whose values are always redacted.
var sensitiveKeys = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|authorization)`)

// String replaces secret-looking substrings in s.
func String(s string) string {
	for _, p := range secretPatterns {
		s = p.ReplaceAllString(s, redacted)
	}
	return s
}

// Action returns a copy of a with secrets removed from every string field.
func Action(a action.Action) action.Action {
	a.Command = String(a.Command)
	a.URL = String(a.URL)
	a.Args = redactValue("", a.Args).(map[string]any)
	return a
}

func redactValue(key string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = redactValue(k, val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = redactValue(key, val)
		}
		return out
	case string:
		if key != "" && sensitiveKeys.MatchString(key) {
			return redacted
		}
		return String(t)
	case nil:
		if key == "" {
			return map[string]any{}
		}
		return nil
	default:
		return t
	}
}
