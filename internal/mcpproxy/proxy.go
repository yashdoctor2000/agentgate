// Package mcpproxy wraps a stdio MCP server so clients without hooks
// (for example Claude Desktop) still go through agentgate.
//
// MCP's stdio transport is newline-delimited JSON-RPC. The proxy starts the
// real server as a child process, inspects every client message, asks the
// gateway about tools/call requests, and either forwards them or answers
// with a JSON-RPC error. Server output is passed back unchanged.
package mcpproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"

	"github.com/yashdoctor2000/agentgate/internal/action"
	"github.com/yashdoctor2000/agentgate/internal/client"
)

// Decider is satisfied by *client.Client; an interface keeps tests simple.
type Decider interface {
	Decide(ctx context.Context, a action.Action) (action.Decision, error)
}

// Proxy forwards one stdio MCP session.
type Proxy struct {
	Server    string // name used in policy matching, e.g. "splitwise"
	SessionID string
	Decider   Decider
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// Run starts cmd and pipes MCP traffic between in/out and the child.
func (p *Proxy) Run(ctx context.Context, cmd *exec.Cmd, in io.Reader, out io.Writer) error {
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream server: %w", err)
	}

	var mu sync.Mutex // serializes writes to out
	write := func(b []byte) {
		mu.Lock()
		defer mu.Unlock()
		out.Write(append(b, '\n'))
	}

	// upstream -> client
	go func() {
		sc := newScanner(childOut)
		for sc.Scan() {
			write(append([]byte(nil), sc.Bytes()...))
		}
	}()

	// client -> upstream
	sc := newScanner(in)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		if reply, blocked := p.inspect(ctx, line); blocked {
			write(reply)
			continue
		}
		if _, err := childIn.Write(append(line, '\n')); err != nil {
			break
		}
	}
	childIn.Close()
	return cmd.Wait()
}

// inspect returns (errorReply, true) when the message must not be forwarded.
func (p *Proxy) inspect(ctx context.Context, line []byte) ([]byte, bool) {
	var msg rpcMessage
	if json.Unmarshal(line, &msg) != nil || msg.Method != "tools/call" {
		return nil, false
	}
	var params toolCallParams
	_ = json.Unmarshal(msg.Params, &params)

	a := action.Action{
		Agent:     "mcp-proxy",
		SessionID: p.SessionID,
		Kind:      action.MCPCall,
		Server:    p.Server,
		Tool:      params.Name,
		Args:      params.Arguments,
	}
	d, err := p.Decider.Decide(ctx, a)
	if err != nil {
		d = client.FailSafe(a, err)
	}
	if d.Verdict == action.Allow {
		return nil, false
	}

	// No approval hold yet, so "ask" is refused with an explanation.
	msgText := "Blocked by agentgate (" + d.Rule + "): " + d.Reason
	if d.Verdict == action.Ask {
		msgText = "agentgate requires approval for this call (" + d.Rule + "): " + d.Reason
	}
	reply, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"error":   map[string]any{"code": -32001, "message": msgText},
	})
	slog.Info("mcp call blocked", "server", p.Server, "tool", params.Name, "verdict", d.Verdict)
	return reply, true
}

func newScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024) // MCP results can be large
	return sc
}
