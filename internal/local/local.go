// Package local wires up what the hook and the MCP proxy both need: the
// policy file, the SQLite store and the engine on top of them.
package local

import (
	"errors"
	"os"
	"path/filepath"

	"agentgate/internal/engine"
	"agentgate/internal/policy"
	"agentgate/internal/store"
	"agentgate/policies"
)

// Local is an engine backed by the user's own policy and database.
// Embedding *engine.Engine means Local has its Decide method too.
type Local struct {
	*engine.Engine
	Store *store.Store
}

// Open loads the policy and opens the database.
//
// Policy: policyPath, else ~/.agentgate/policy.json if it exists, else the
// default policy built into the binary. Database: dbPath, else
// ~/.agentgate/agentgate.db.
func Open(policyPath, dbPath string) (*Local, error) {
	pol, err := loadPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	if dbPath == "" {
		if dbPath, err = store.DefaultPath(); err != nil {
			return nil, err
		}
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	return &Local{Engine: &engine.Engine{Policy: pol, Sessions: st, Recorder: st}, Store: st}, nil
}

// Close closes the database.
func (l *Local) Close() error { return l.Store.Close() }

func loadPolicy(path string) (*policy.Policy, error) {
	if path != "" {
		return policy.Load(path)
	}
	if home, err := os.UserHomeDir(); err == nil {
		user := filepath.Join(home, ".agentgate", "policy.json")
		if _, err := os.Stat(user); err == nil {
			return policy.Load(user)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return policy.Parse(policies.Default, "built-in default")
}
