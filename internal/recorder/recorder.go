// Package recorder stores every decision as an event.
//
// Writes go through a buffered channel so a slow disk (or, later, a slow
// Postgres) never blocks the agent. The skeleton writes JSON lines to a
// file; a Postgres implementation plugs in behind the same interface.
package recorder

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/yashdoctor2000/agentgate/internal/action"
)

// Recorder persists events.
type Recorder interface {
	Record(e action.Event)
	Close() error
}

// JSONL appends redacted events to a file, one JSON object per line.
type JSONL struct {
	ch   chan action.Event
	wg   sync.WaitGroup
	f    *os.File
	once sync.Once
}

// NewJSONL opens (or creates) path and starts the background writer.
func NewJSONL(path string, buffer int) (*JSONL, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create event dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open event log: %w", err)
	}
	r := &JSONL{ch: make(chan action.Event, buffer), f: f}
	r.wg.Add(1)
	go r.loop()
	return r, nil
}

// Record queues an event. If the buffer is full the event is dropped and
// logged rather than blocking the agent.
func (r *JSONL) Record(e action.Event) {
	e.Action = RedactAction(e.Action)
	select {
	case r.ch <- e:
	default:
		slog.Warn("recorder buffer full, dropping event", "tool", e.Action.Tool)
	}
}

func (r *JSONL) loop() {
	defer r.wg.Done()
	w := bufio.NewWriter(r.f)
	enc := json.NewEncoder(w)
	for e := range r.ch {
		if err := enc.Encode(e); err != nil {
			slog.Error("write event", "err", err)
		}
		if len(r.ch) == 0 { // flush when we've caught up
			_ = w.Flush()
		}
	}
	_ = w.Flush()
}

// Close drains pending events and closes the file.
func (r *JSONL) Close() error {
	var err error
	r.once.Do(func() {
		close(r.ch)
		r.wg.Wait()
		err = r.f.Close()
	})
	return err
}
