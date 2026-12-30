package session

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// The hub deletes no session record, so what is stored only grows. These
// bound what a start and a view take from it.
const (
	// maxReads is how many records one view reads. It is well over the
	// sessions that a view shows, because some turn out not to belong in it.
	maxReads = 500
	// maxStartReads is how many records a start reads. A key does not tell
	// whether its session is still open, and one that is missed ends with the
	// restart, so this is most of what one credential can open in a day. At
	// 50 ms a read it takes 16 seconds.
	maxStartReads = 5000
	// maxPages is how many pages of 1,000 keys one of them lists.
	maxPages = 100
	// readers is how many records are read at once.
	readers = 16
)

const (
	dayForm   = "2006-01-02"
	monthForm = "2006-01"
	timeForm  = "150405"
)

// record is what a key says about the session stored there. It is enough to
// choose which ones to read.
type record struct {
	key        string
	handle     string
	credential string
	space      string
	project    string
	// opened is exact to the second.
	opened time.Time
	// old marks a key from before keys said more than the day and the
	// handle. Its opened is the end of that day.
	old bool
}

// newKey returns where a session is stored. IDs, slugs and handles have no
// dots in them.
func newKey(s *Session) string {
	project := s.Project
	if project == "" {
		project = "-"
	}
	opened := s.Opened.UTC()
	return prefix + opened.Format(dayForm) + "/" +
		strings.Join([]string{opened.Format(timeForm), s.Handle, s.CredentialID, s.Space, project, "json"}, ".")
}

func parseKey(key string) (record, bool) {
	day, name, _ := strings.Cut(strings.TrimPrefix(key, prefix), "/")
	opened, err := time.Parse(dayForm, day)
	if err != nil {
		return record{}, false
	}
	parts := strings.Split(name, ".")
	if len(parts) == 6 {
		if at, err := time.Parse(dayForm+timeForm, day+parts[0]); err == nil {
			r := record{key: key, handle: parts[1], credential: parts[2], space: parts[3], project: parts[4], opened: at}
			if r.project == "-" {
				r.project = ""
			}
			return r, true
		}
	}
	return record{key: key, handle: parts[0], opened: opened.AddDate(0, 0, 1).Add(-time.Second), old: true}, true
}

// scan lists the sessions that may have been active after a time. It starts
// with the newest day and reports false when there were too many to list.
func (m *Manager) scan(ctx context.Context, since time.Time) (found []record, all bool, err error) {
	page, err := m.store.List(ctx, prefix, "", 1)
	if err != nil {
		return nil, false, err
	}
	// Sessions are stored by the day they opened, so the listing starts a
	// day early to catch one that opened before the date and ran past it.
	from := since.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	if len(page.Keys) > 0 {
		// There is nothing to list before the first one.
		if first, ok := parseKey(page.Keys[0]); ok {
			if day := first.opened.Truncate(24 * time.Hour); day.After(from) {
				from = day
			}
		}
	} else if page.Next == "" {
		return nil, true, nil
	}
	pages := 0
	// list lists a prefix to its end, or its first page alone.
	list := func(span string, onlyFirst bool) (got []record, whole bool, err error) {
		cursor := ""
		for pages < maxPages {
			pages++
			page, err := m.store.List(ctx, prefix+span, cursor, 1000)
			if err != nil {
				return nil, false, err
			}
			for _, k := range page.Keys {
				if r, ok := parseKey(k); ok && !r.opened.Before(from) {
					got = append(got, r)
				}
			}
			if page.Next == "" || onlyFirst {
				return got, page.Next == "", nil
			}
			cursor = page.Next
		}
		return got, false, nil
	}
	// A listing gives the oldest first, and there may be no room for all of
	// it. So a month that takes more than a page is listed again by the day.
	today := m.now().UTC().Truncate(24 * time.Hour)
	for month := startOfMonth(today); !month.AddDate(0, 1, -1).Before(from); month = month.AddDate(0, -1, 0) {
		got, whole, err := list(month.Format(monthForm)+"-", true)
		if err != nil {
			return nil, false, err
		}
		if whole {
			found = append(found, got...)
			continue
		}
		for day := month.AddDate(0, 1, -1); !day.Before(month) && !day.Before(from); day = day.AddDate(0, 0, -1) {
			if day.After(today) {
				continue
			}
			got, whole, err := list(day.Format(dayForm)+"/", false)
			if err != nil {
				return nil, false, err
			}
			found = append(found, got...)
			if !whole {
				return found, false, nil
			}
		}
	}
	return found, true, nil
}

func startOfMonth(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// read reads records from the store, several at once. It leaves out one that
// is gone, and one that keep refuses, if keep is given.
func (m *Manager) read(ctx context.Context, list []record, keep func(*Session) bool) ([]Session, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	got := make([]*Session, len(list))
	turn := make(chan struct{}, readers)
	var wg sync.WaitGroup
	for i, r := range list {
		turn <- struct{}{}
		wg.Go(func() {
			defer func() { <-turn }()
			s, err := m.readOne(ctx, r.key)
			if err != nil {
				cancel(err)
			}
			if s != nil && (keep == nil || keep(s)) {
				got[i] = s
			}
		})
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(got))
	for _, s := range got {
		if s != nil {
			out = append(out, *s)
		}
	}
	return out, nil
}

func (m *Manager) readOne(ctx context.Context, key string) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	obj, err := m.store.Read(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &Session{key: key, turn: make(chan struct{}, 1)}
	if err := json.Unmarshal(obj.Data, s); err != nil {
		return nil, err
	}
	return s, nil
}

// share cuts a list to n and keeps its order. Each owner gets an even part,
// from the front of the list, and one with few keeps them all. So nobody can
// push another's out.
func share[T any](list []T, n int, owner func(T) string) []T {
	if len(list) <= n {
		return list
	}
	order, rank, seen := make([]int, len(list)), make([]int, len(list)), map[string]int{}
	for i, v := range list {
		o := owner(v)
		order[i], rank[i] = i, seen[o]
		seen[o]++
	}
	sort.SliceStable(order, func(a, b int) bool { return rank[order[a]] < rank[order[b]] })
	order = order[:n]
	sort.Ints(order)
	out := make([]T, n)
	for i, at := range order {
		out[i] = list[at]
	}
	return out
}

func recordOwner(r record) string   { return r.credential }
func sessionOwner(s Session) string { return s.CredentialID }
