// Package session keeps per-session state (for now, just taint).
//
// In-memory for the skeleton; moves to Postgres with the rest of the
// event store so state survives gateway restarts.
package session

import "sync"

// Store tracks which sessions have read untrusted content.
type Store struct {
	mu      sync.RWMutex
	tainted map[string]bool
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{tainted: make(map[string]bool)}
}

// Tainted reports whether the session has read untrusted content.
func (s *Store) Tainted(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tainted[id]
}

// MarkTainted records that the session read untrusted content.
func (s *Store) MarkTainted(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tainted[id] = true
}
