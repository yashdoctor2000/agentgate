// Package engine makes the decision for one tool call: it evaluates the
// policy, updates the session's taint and records the event.
//
// It does not care where the session memory and the log live. Today the
// server passes in-memory ones; later the hook passes SQLite ones.
package engine

import (
	"time"

	"agentgate/internal/action"
	"agentgate/internal/policy"
)

// Sessions remembers which sessions have read untrusted content.
// In Go an interface is satisfied by any type with these methods, with no
// "implements" keyword, like a C# interface the type never has to declare.
type Sessions interface {
	Tainted(id string) bool
	MarkTainted(id string)
}

// Recorder stores one event per decision. It is declared here, by the code
// that uses it, with only the method the engine needs.
type Recorder interface {
	Record(e action.Event)
}

// Engine decides allow, ask or deny for tool calls.
type Engine struct {
	Policy   *policy.Policy
	Sessions Sessions
	Recorder Recorder // optional
}

// Decide evaluates one action, updates session state and records the event.
func (e *Engine) Decide(a action.Action) action.Decision {
	d, taints := e.Policy.Evaluate(a, e.Sessions.Tainted(a.SessionID))
	if taints {
		e.Sessions.MarkTainted(a.SessionID)
	}
	if e.Recorder != nil {
		e.Recorder.Record(action.Event{Time: time.Now().UTC(), Action: a, Decision: d})
	}
	return d
}

// FailSafe is the decision used when agentgate itself is broken (policy
// unreadable, database unopenable): reads stay allowed, everything else asks.
func FailSafe(a action.Action, err error) action.Decision {
	if a.Kind == action.FileRead {
		return action.Decision{Verdict: action.Allow, Rule: "fail-open-read", Reason: err.Error()}
	}
	return action.Decision{Verdict: action.Ask, Rule: "fail-safe", Reason: "agentgate unavailable: " + err.Error()}
}
