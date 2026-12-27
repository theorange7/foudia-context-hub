// Package session tracks work sessions. A session runs from a check-in
// until it has been idle for the timeout, and the hub closes it itself.
package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

const prefix = "sessions/"

// Checkpoint is a short entry added when something is decided or finished.
type Checkpoint struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
	Path string    `json:"path"`
}

// Session is one stretch of an agent's work.
type Session struct {
	Handle       string       `json:"handle"`
	CredentialID string       `json:"credential"`
	Alias        string       `json:"alias"`
	Space        string       `json:"space"`
	Project      string       `json:"project,omitempty"`
	Intent       string       `json:"intent"`
	Label        string       `json:"claimed_label,omitempty"`
	Opened       time.Time    `json:"opened"`
	LastActivity time.Time    `json:"last_activity"`
	Closed       *time.Time   `json:"closed,omitempty"`
	Checkpoints  []Checkpoint `json:"checkpoints,omitempty"`
	Read         []string     `json:"read,omitempty"`
	Written      []string     `json:"written,omitempty"`
}

// Manager holds the open sessions in memory and saves each one to the
// instance container at check-in, at each write and checkpoint, and at
// close.
type Manager struct {
	store storage.Store
	idle  time.Duration
	now   func() time.Time

	mu   sync.Mutex
	open map[string]*Session
}

// NewManager returns a manager that closes a session once it has been
// idle for the given time. It loads the sessions that were open when the
// hub last stopped.
func NewManager(ctx context.Context, store storage.Store, idle time.Duration, now func() time.Time) (*Manager, error) {
	if now == nil {
		now = time.Now
	}
	m := &Manager{store: store, idle: idle, now: now, open: make(map[string]*Session)}
	recent, err := m.stored(ctx, now().Add(-idle-24*time.Hour))
	if err != nil {
		return nil, err
	}
	for i := range recent {
		if s := recent[i]; s.Closed == nil {
			m.open[s.Handle] = &s
		}
	}
	return m, m.CloseIdle(ctx)
}

func key(s *Session) string {
	return prefix + s.Opened.UTC().Format("2006-01-02") + "/" + s.Handle + ".json"
}

func (m *Manager) save(ctx context.Context, s *Session) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = m.store.Write(ctx, key(s), data, storage.Always())
	return err
}

// Open starts a session, saves it and returns a copy.
func (m *Manager) Open(ctx context.Context, credentialID, alias, space, project, intent, label string) (Session, error) {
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
	if err := m.save(ctx, s); err != nil {
		return Session{}, err
	}
	m.open[s.Handle] = s
	return *s, nil
}

// live returns the session if it is open, owned by the credential and not
// idle past the timeout. The caller holds the lock.
func (m *Manager) live(handle, credentialID string) (*Session, bool) {
	s, ok := m.open[handle]
	if !ok || s.CredentialID != credentialID {
		return nil, false
	}
	if m.now().Sub(s.LastActivity) >= m.idle {
		return nil, false
	}
	return s, true
}

func appendOnce(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// Touch records a call on a live session. A non-empty read or written path
// is added to the files the session touched. It reports false when the
// handle is unknown, idle past the timeout, or owned by another credential.
func (m *Manager) Touch(ctx context.Context, handle, credentialID, read, written string) (Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.live(handle, credentialID)
	if !ok {
		return Session{}, false
	}
	s.LastActivity = m.now().UTC()
	if read != "" {
		s.Read = appendOnce(s.Read, read)
	}
	if written != "" {
		s.Written = appendOnce(s.Written, written)
		// A failed save loses only the list of files touched. The audit
		// chain still holds the write itself.
		_ = m.save(ctx, s)
	}
	return *s, true
}

// AddCheckpoint records a checkpoint on a live session.
func (m *Manager) AddCheckpoint(ctx context.Context, handle, credentialID, text, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.live(handle, credentialID)
	if !ok {
		return errors.New("session: not live")
	}
	now := m.now().UTC()
	s.LastActivity = now
	s.Checkpoints = append(s.Checkpoints, Checkpoint{Time: now, Text: text, Path: path})
	s.Written = appendOnce(s.Written, path)
	return m.save(ctx, s)
}

// CloseIdle closes every session that has been idle for the timeout. A
// session's end is its last activity plus the timeout.
func (m *Manager) CloseIdle(ctx context.Context) error {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	for handle, s := range m.open {
		if now.Sub(s.LastActivity) < m.idle {
			continue
		}
		end := s.LastActivity.Add(m.idle).UTC()
		s.Closed = &end
		if err := m.save(ctx, s); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			s.Closed = nil
			continue
		}
		delete(m.open, handle)
	}
	return firstErr
}

// Run closes idle sessions once a minute until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = m.CloseIdle(ctx)
		}
	}
}

func (m *Manager) stored(ctx context.Context, since time.Time) ([]Session, error) {
	var out []Session
	// Sessions are stored by the day they opened, so the listing starts a
	// day early to catch one that opened before the date and ran past it.
	start := prefix + since.UTC().Add(-24*time.Hour).Format("2006-01-02")
	cursor := ""
	for {
		page, err := m.store.List(ctx, prefix, cursor, 1000)
		if err != nil {
			return nil, err
		}
		for _, k := range page.Keys {
			if k < start {
				continue
			}
			obj, err := m.store.Read(ctx, k)
			if err != nil {
				return nil, err
			}
			var s Session
			if err := json.Unmarshal(obj.Data, &s); err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		if page.Next == "" {
			return out, nil
		}
		cursor = page.Next
	}
}

// Since returns the sessions that were active after a time, oldest first.
// An open session shows its state in memory.
func (m *Manager) Since(ctx context.Context, since time.Time) ([]Session, error) {
	stored, err := m.stored(ctx, since)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Session
	for _, s := range stored {
		if live, ok := m.open[s.Handle]; ok {
			s = *live
		}
		if s.LastActivity.Before(since) && s.Opened.Before(since) {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Opened.Before(out[j].Opened) })
	return out, nil
}
