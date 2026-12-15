// Package client is the small HTTP client that hooks and the MCP proxy use
// to ask the gateway for a decision.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

// DefaultURL is where `agentgate serve` listens by default.
const DefaultURL = "http://127.0.0.1:7420"

// Client talks to a running gateway.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// New returns a client with a short timeout: a hook must never hang the agent.
func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 3 * time.Second}}
}

// Decide asks the gateway what to do with a.
func (c *Client) Decide(ctx context.Context, a action.Action) (action.Decision, error) {
	body, err := json.Marshal(a)
	if err != nil {
		return action.Decision{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/decide", bytes.NewReader(body))
	if err != nil {
		return action.Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return action.Decision{}, fmt.Errorf("gateway unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return action.Decision{}, fmt.Errorf("gateway returned %s", resp.Status)
	}
	var d action.Decision
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return action.Decision{}, fmt.Errorf("decode decision: %w", err)
	}
	return d, nil
}

// FailSafe is the decision used when the gateway can't be reached:
// reads stay allowed, everything else falls back to asking the human.
func FailSafe(a action.Action, err error) action.Decision {
	if a.Kind == action.FileRead {
		return action.Decision{Verdict: action.Allow, Rule: "fail-open-read", Reason: err.Error()}
	}
	return action.Decision{Verdict: action.Ask, Rule: "fail-safe", Reason: "agentgate unavailable: " + err.Error()}
}
