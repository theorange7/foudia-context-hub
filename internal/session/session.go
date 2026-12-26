// Package session tracks work sessions. A session runs from a check-in
// until it has been idle for the timeout, and the hub closes it itself.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Session is one stretch of an agent's work.
type Session struct {
	Handle       string    `json:"handle"`
	CredentialID string    `json:"credential"`
	Alias        string    `json:"alias"`
	Space        string    `json:"space"`
	Project      string    `json:"project,omitempty"`
	Intent       string    `json:"intent"`
	Label        string    `json:"claimed_label,omitempty"`
	Opened       time.Time `json:"opened"`
	LastActivity time.Time `json:"last_activity"`
}

// Manager holds the open sessions in memory.
type Manager struct {
	idle time.Duration
	now  func() time.Time

	mu   sync.Mutex
	open map[string]*Session
}

// NewManager returns a manager that treats a session as closed once it has
// been idle for the given time.
func NewManager(idle time.Duration, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{idle: idle, now: now, open: make(map[string]*Session)}
}

// Open starts a session and returns a copy of it.
func (m *Manager) Open(credentialID, alias, space, project, intent, label string) (Session, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return Session{}, err
	}
	now := m.now().UTC()
	s := &Session{
		Handle:       "s_" + hex.EncodeToString(b),
		CredentialID: credentialID,
		Alias:        alias,
		Space:        space,
		Project:      project,
		Intent:       intent,
		Label:        label,
		Opened:       now,
		LastActivity: now,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.open[s.Handle] = s
	return *s, nil
}

// Touch records activity on a live session that belongs to the credential.
// It reports false when the handle is unknown, idle past the timeout, or
// owned by another credential.
func (m *Manager) Touch(handle, credentialID string) (Session, bool) {
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.open[handle]
	if !ok || s.CredentialID != credentialID {
		return Session{}, false
	}
	if now.Sub(s.LastActivity) >= m.idle {
		delete(m.open, handle)
		return Session{}, false
	}
	s.LastActivity = now
	return *s, true
}
