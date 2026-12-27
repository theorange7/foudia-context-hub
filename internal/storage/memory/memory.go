// Package memory is the in-memory storage adapter. It is for tests and for
// running the hub in development. It keeps nothing after the process exits.
package memory

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

type entry struct {
	data    []byte
	version uint64
}

// Store is an in-memory storage.Store.
type Store struct {
	name string

	mu      sync.Mutex
	objects map[string]entry
	counter uint64
}

// New returns an empty store. The name is reported by Describe.
func New(name string) *Store {
	return &Store{name: name, objects: make(map[string]entry)}
}

var _ storage.Store = (*Store)(nil)

func token(v uint64) storage.VersionToken {
	return storage.VersionToken(strconv.FormatUint(v, 10))
}

// Read returns the object at key.
func (s *Store) Read(_ context.Context, key string) (storage.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.objects[key]
	if !ok {
		return storage.Object{}, storage.ErrNotFound
	}
	return storage.Object{Data: append([]byte(nil), e.data...), Version: token(e.version)}, nil
}

// Write stores data at key if the condition holds.
func (s *Store) Write(_ context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, exists := s.objects[key]
	if cond.IsIfAbsent() && exists {
		return "", storage.ErrPrecondition
	}
	if v, ok := cond.Version(); ok && (!exists || token(e.version) != v) {
		return "", storage.ErrPrecondition
	}
	s.counter++
	s.objects[key] = entry{data: append([]byte(nil), data...), version: s.counter}
	return token(s.counter), nil
}

// List returns keys with the prefix, after the cursor, in ascending order.
func (s *Store) List(_ context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 1000
	}
	var keys []string
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) && k > cursor {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var page storage.Page
	if len(keys) > limit {
		keys = keys[:limit]
		page.Next = keys[limit-1]
	}
	page.Keys = keys
	return page, nil
}

// Delete removes key. Deleting a missing key is not an error.
func (s *Store) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objects, key)
	return nil
}

// Describe reports that the memory store has no lock.
func (s *Store) Describe(context.Context) (storage.Description, error) {
	return storage.Description{Adapter: "memory", Container: s.name, Lock: storage.Lock{Kind: "none"}}, nil
}
