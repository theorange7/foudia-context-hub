// Package session tracks work sessions. A session runs from a check-in
// until it has been idle for the timeout, and the hub closes it itself.
package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/limit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

const prefix = "sessions/"

const (
	// A credential may open openBurst sessions at once, and one more for
	// each OpenEvery that passes. Each one is a record that is kept for good.
	// The burst lets dozens of sub-agents on one credential start together,
	// and the rate lets twenty of them check in every five minutes without
	// end. An agent over the cap waits for seconds, and its open sessions go
	// on.
	openBurst = 60
	OpenEvery = 15 * time.Second
)

// saveLimit bounds one save with the wait for its turn, so that a store that
// hangs does not hold a session for ever.
const saveLimit = 10 * time.Second

// ErrTooMany means a credential opened too many sessions in a short time.
var ErrTooMany = errors.New("session: too many new sessions")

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

	key string // where it is stored
	// turn holds the one save under way.
	turn chan struct{}
}

// Manager holds the open sessions in memory and saves each one to the
// instance container at check-in, at each write and checkpoint, and at
// close. No store call is made while mu is held, because every tool call with
// a session handle takes it.
type Manager struct {
	store storage.Store
	idle  time.Duration
	now   func() time.Time
	fresh *limit.Bucket // new sessions by credential

	mu   sync.Mutex
	open map[string]*Session
}

// NewManager returns a manager that closes a session once it has been
// idle for the given time. It loads the sessions that were open when the
// hub last stopped. With more than maxStartReads recent sessions it loads the
// newest of each credential, and an agent whose session is left out checks in
// again.
func NewManager(ctx context.Context, store storage.Store, idle time.Duration, now func() time.Time) (*Manager, error) {
	if now == nil {
		now = time.Now
	}
	m := &Manager{
		store: store, idle: idle, now: now, open: make(map[string]*Session),
		fresh: limit.NewBucket(openBurst, OpenEvery, now),
	}
	found, _, err := m.scan(ctx, now().Add(-idle-24*time.Hour))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(found, func(i, j int) bool { return found[j].opened.Before(found[i].opened) })
	isOpen := func(s *Session) bool { return s.Closed == nil }
	open, err := m.read(ctx, share(found, maxStartReads, recordOwner), isOpen)
	if err != nil {
		return nil, err
	}
	for _, s := range open {
		m.open[s.Handle] = &s
	}
	return m, nil
}

// save stores a session as it stands. The saves of one session take turns,
// and each takes its copy when its turn comes, so the last one has every
// change made before it.
func (m *Manager) save(ctx context.Context, s *Session) error {
	ctx, cancel := context.WithTimeout(ctx, saveLimit)
	defer cancel()
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	m.mu.Lock()
	now := *s
	m.mu.Unlock()
	data, err := json.Marshal(now)
	if err != nil {
		return err
	}
	_, err = m.store.Write(ctx, s.key, data, storage.Always())
	return err
}

// Open starts a session, saves it and returns a copy. It returns ErrTooMany
// to a credential that is over its cap.
func (m *Manager) Open(ctx context.Context, credentialID, alias, space, project, intent, label string) (Session, error) {
	if !m.fresh.Take(credentialID) {
		return Session{}, ErrTooMany
	}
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
		turn:         make(chan struct{}, 1),
	}
	s.key = newKey(s)
	if err := m.save(ctx, s); err != nil {
		return Session{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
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
	s, ok := m.live(handle, credentialID)
	if !ok {
		m.mu.Unlock()
		return Session{}, false
	}
	s.LastActivity = m.now().UTC()
	if read != "" {
		s.Read = appendOnce(s.Read, read)
	}
	if written != "" {
		s.Written = appendOnce(s.Written, written)
	}
	now := *s
	m.mu.Unlock()
	if written != "" {
		// A failed save loses only the list of files touched. The audit
		// chain still holds the write itself.
		_ = m.save(ctx, s)
	}
	return now, true
}

// AddCheckpoint records a checkpoint on a live session, once for each path.
// A repeat saves the session again, because the save may be what failed.
func (m *Manager) AddCheckpoint(ctx context.Context, handle, credentialID, text, path string) error {
	m.mu.Lock()
	s, ok := m.live(handle, credentialID)
	if !ok {
		m.mu.Unlock()
		return errors.New("session: not live")
	}
	now := m.now().UTC()
	s.LastActivity = now
	if !slices.ContainsFunc(s.Checkpoints, func(have Checkpoint) bool { return have.Path == path }) {
		s.Checkpoints = append(s.Checkpoints, Checkpoint{Time: now, Text: text, Path: path})
		s.Written = appendOnce(s.Written, path)
	}
	m.mu.Unlock()
	return m.save(ctx, s)
}

// CloseIdle closes every session that has been idle for the timeout. A
// session's end is its last activity plus the timeout. It stops at the first
// save that fails, because the store is likely to fail the rest too. They
// stay idle until the next time.
func (m *Manager) CloseIdle(ctx context.Context) error {
	now := m.now()
	var idle []*Session
	m.mu.Lock()
	for _, s := range m.open {
		if now.Sub(s.LastActivity) >= m.idle {
			idle = append(idle, s)
		}
	}
	m.mu.Unlock()
	for _, s := range idle {
		if err := m.close(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// close closes one idle session. Nothing can use it while it is saved: live
// refuses a session that was idle for the timeout, saved or not.
func (m *Manager) close(ctx context.Context, s *Session) error {
	m.mu.Lock()
	end := s.LastActivity.Add(m.idle).UTC()
	s.Closed = &end
	m.mu.Unlock()
	err := m.save(ctx, s)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		s.Closed = nil
		return err
	}
	delete(m.open, s.Handle)
	return nil
}

// Run closes idle sessions, now and then once a minute, until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	_ = m.CloseIdle(ctx)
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

// Since returns the sessions that were active after a time, oldest first, and
// no more than limit of them. Show says whether a session in a space and
// project belongs in the view. An open session shows its state in memory.
//
// Cut is true when some may be missing. What there is room for is shared out
// evenly between credentials.
func (m *Manager) Since(ctx context.Context, since time.Time, limit int, show func(space, project string) bool) (list []Session, cut bool, err error) {
	found, all, err := m.scan(ctx, since)
	if err != nil {
		return nil, false, err
	}
	// The open ones are all here, so none of them is missed or read.
	open := map[string]Session{}
	m.mu.Lock()
	for handle, s := range m.open {
		open[handle] = *s
	}
	m.mu.Unlock()
	// A session that the view leaves out must not take up what is read. An
	// old key does not tell, so its record is read first.
	var wanted []record
	for _, r := range found {
		if _, ok := open[r.handle]; !ok && (r.old || show(r.space, r.project)) {
			wanted = append(wanted, r)
		}
	}
	// Those that opened after the date come first, the oldest ahead. Of
	// those before it, the newest are the likeliest to have run past it.
	start := since.UTC().Truncate(time.Second)
	sort.SliceStable(wanted, func(i, j int) bool {
		a, b := wanted[i].opened, wanted[j].opened
		switch after := !a.Before(start); {
		case after != !b.Before(start):
			return after
		case after:
			return a.Before(b)
		}
		return b.Before(a)
	})
	picked := share(wanted, maxReads, recordOwner)
	cut = !all || len(picked) < len(wanted)

	inView := func(s *Session) bool {
		return show(s.Space, s.Project) && !(s.LastActivity.Before(since) && s.Opened.Before(since))
	}
	stored, err := m.read(ctx, picked, nil)
	if err != nil {
		return nil, false, err
	}
	now := m.now()
	for _, s := range slices.AppendSeq(stored, maps.Values(open)) {
		if !inView(&s) {
			continue
		}
		if end := s.LastActivity.Add(m.idle).UTC(); s.Closed == nil && !end.After(now) {
			// It is over, and its record does not say so yet.
			s.Closed = &end
		}
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Opened.Before(list[j].Opened) })
	shown := share(list, limit, sessionOwner)
	return shown, cut || len(shown) < len(list), nil
}
