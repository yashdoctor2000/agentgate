// Package server exposes the gateway's HTTP API.
//
//	POST /v1/decide   Action JSON in, Decision JSON out
//	GET  /healthz     liveness
package server

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"agentgate/internal/action"
	"agentgate/internal/engine"
	"agentgate/internal/policy"
	"agentgate/internal/recorder"
	"agentgate/internal/session"
)

// Gateway wires the policy engine, session state and recorder together.
type Gateway struct {
	Policy   *policy.Policy
	Sessions *session.Store
	Recorder recorder.Recorder
}

// Decide evaluates one action, updates session state and records the event.
func (g *Gateway) Decide(a action.Action) action.Decision {
	eng := engine.Engine{Policy: g.Policy, Sessions: g.Sessions, Recorder: g.Recorder}
	d := eng.Decide(a)
	slog.Info("decision",
		"agent", a.Agent, "session", a.SessionID, "kind", a.Kind,
		"tool", a.Tool, "verdict", d.Verdict, "rule", d.Rule, "tainted", d.Tainted)
	return d
}

// Handler returns the HTTP routes.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /v1/decide", g.handleDecide)
	return mux
}

func (g *Gateway) handleDecide(w http.ResponseWriter, r *http.Request) {
	var a action.Action
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&a); err != nil {
		http.Error(w, "invalid action: "+err.Error(), http.StatusBadRequest)
		return
	}
	if a.Kind == "" || a.Tool == "" {
		http.Error(w, "action needs kind and tool", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(g.Decide(a))
}
