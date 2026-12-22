// Package store keeps agentgate's memory in one SQLite file: which sessions
// are tainted, and a log of every decision.
//
// It uses modernc.org/sqlite, a pure Go driver, so there is no C compiler and
// the binary stays a single file. Each hook call is a short-lived process that
// opens the file, does its work and exits, so concurrent hooks share the file
// through SQLite's own locking (WAL mode plus a busy timeout).
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"agentgate/internal/action"
	"agentgate/internal/redact"
)

const schema = `
CREATE TABLE IF NOT EXISTS sessions (
	id         TEXT PRIMARY KEY,
	tainted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	time       TEXT NOT NULL,
	agent      TEXT NOT NULL,
	session_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	tool       TEXT NOT NULL,
	verdict    TEXT NOT NULL,
	rule       TEXT NOT NULL,
	reason     TEXT NOT NULL,
	tainted    INTEGER NOT NULL,
	action     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
`

// Store is a SQLite-backed session memory and event log. It satisfies the
// engine's Sessions and Recorder interfaces.
type Store struct {
	db  *sql.DB
	err error // first error seen by Tainted, MarkTainted or Record
}

// DefaultPath is where each user's database lives: ~/.agentgate/agentgate.db.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".agentgate", "agentgate.db"), nil
}

// Open opens (and creates, if needed) the database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	// Pragmas in the DSN run on every new connection.
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// One connection is enough for a short-lived hook and avoids self-locking.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create tables: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Err returns the first error the store hit while serving the engine, or nil.
// Tainted, MarkTainted and Record have no error return (the engine's small
// interfaces don't have one), so callers check this afterwards.
func (s *Store) Err() error { return s.err }

func (s *Store) fail(err error) {
	if s.err == nil {
		s.err = err
	}
}

// Tainted reports whether the session read untrusted content.
// If the database can't be read it answers true: failing closed means the
// session is treated as tainted (outbound calls ask) rather than silently clean.
func (s *Store) Tainted(id string) bool {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id = ?`, id).Scan(&n)
	if err != nil {
		s.fail(fmt.Errorf("read taint: %w", err))
		return true
	}
	return n > 0
}

// MarkTainted records that the session read untrusted content.
func (s *Store) MarkTainted(id string) {
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO sessions (id, tainted_at) VALUES (?, ?)`,
		id, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		s.fail(fmt.Errorf("mark taint: %w", err))
	}
}

// Record writes one event. Secrets are redacted before they reach the disk.
func (s *Store) Record(e action.Event) {
	e.Action = redact.Action(e.Action)
	raw, err := json.Marshal(e.Action)
	if err != nil {
		s.fail(fmt.Errorf("encode event: %w", err))
		return
	}
	tainted := 0
	if e.Decision.Tainted {
		tainted = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO events (time, agent, session_id, kind, tool, verdict, rule, reason, tainted, action)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Time.UTC().Format(time.RFC3339Nano), e.Action.Agent, e.Action.SessionID,
		string(e.Action.Kind), e.Action.Tool, string(e.Decision.Verdict),
		e.Decision.Rule, e.Decision.Reason, tainted, string(raw))
	if err != nil {
		s.fail(fmt.Errorf("record event: %w", err))
	}
}

// Event is one row from the log, for the `log` command.
type Event struct {
	ID        int64
	Time      time.Time
	Agent     string
	SessionID string
	Kind      string
	Tool      string
	Verdict   string
	Rule      string
	Reason    string
	Tainted   bool
	Action    string // redacted JSON of the action
}

// Filter narrows what Recent returns. The zero value means "everything".
type Filter struct {
	Limit       int    // 0 means 50
	OnlyBlocked bool   // only ask and deny
	Session     string // only this session id
}

// Recent returns the newest events first.
func (s *Store) Recent(f Filter) ([]Event, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	query := `SELECT id, time, agent, session_id, kind, tool, verdict, rule, reason, tainted, action
		 FROM events WHERE 1=1`
	var args []any
	if f.OnlyBlocked {
		query += ` AND verdict IN ('ask', 'deny')`
	}
	if f.Session != "" {
		query += ` AND session_id = ?`
		args = append(args, f.Session)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var ev Event
		var ts string
		var tainted int
		if err := rows.Scan(&ev.ID, &ts, &ev.Agent, &ev.SessionID, &ev.Kind, &ev.Tool,
			&ev.Verdict, &ev.Rule, &ev.Reason, &tainted, &ev.Action); err != nil {
			return nil, err
		}
		ev.Time, _ = time.Parse(time.RFC3339Nano, ts)
		ev.Tainted = tainted == 1
		out = append(out, ev)
	}
	return out, rows.Err()
}

// Counts returns how many events are logged and how many sessions are tainted.
func (s *Store) Counts() (events, taintedSessions int, err error) {
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&events); err != nil {
		return
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&taintedSessions)
	return
}
