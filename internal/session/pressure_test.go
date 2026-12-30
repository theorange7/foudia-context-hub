package session

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// silent is a store that takes writes and never answers while it hangs.
type silent struct {
	storage.Store
	hang    atomic.Bool
	waiting chan struct{}
}

func (s *silent) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if s.hang.Load() {
		select {
		case s.waiting <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	}
	return s.Store.Write(ctx, key, data, cond)
}

func TestAStoreThatHangsHoldsUpNoOtherSession(t *testing.T) {
	for name, slow := range map[string]func(context.Context, *Manager, string){
		"touch":      func(ctx context.Context, m *Manager, h string) { m.Touch(ctx, h, "c1", "", "inbox/a.md") },
		"checkpoint": func(ctx context.Context, m *Manager, h string) { _ = m.AddCheckpoint(ctx, h, "c1", "x", "inbox/a.md") },
		"close":      func(ctx context.Context, m *Manager, _ string) { _ = m.CloseIdle(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store := &silent{Store: memory.New("instance"), waiting: make(chan struct{}, 1)}
			var clock atomic.Int64
			clock.Store(time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC).UnixNano())
			m, err := NewManager(ctx, store, 30*time.Minute, func() time.Time { return time.Unix(0, clock.Load()) })
			if err != nil {
				t.Fatal(err)
			}
			first, err := m.Open(ctx, "c1", "scribe", "home", "", "x", "")
			if err != nil {
				t.Fatal(err)
			}
			if name == "close" {
				clock.Add(int64(time.Hour))
			}
			other, err := m.Open(ctx, "c2", "other", "home", "", "y", "")
			if err != nil {
				t.Fatal(err)
			}
			store.hang.Store(true)
			go slow(ctx, m, first.Handle)
			<-store.waiting
			done := make(chan bool, 1)
			go func() {
				_, ok := m.Touch(ctx, other.Handle, "c2", "a.md", "")
				_, _, err := m.Since(ctx, time.Time{}, 10, everything)
				done <- ok && err == nil
			}()
			select {
			case ok := <-done:
				if !ok {
					t.Error("another session was refused")
				}
			case <-time.After(3 * time.Second):
				t.Error("another session waited for the store")
			}
		})
	}
}

func TestASaveThatHangsGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &silent{Store: memory.New("instance")}
		// The callers' own limit is far off.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Hour)
		defer cancel()
		m, err := NewManager(ctx, store, 30*time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		var last Session
		for range 5 {
			if last, err = m.Open(ctx, "c1", "scribe", "home", "", "x", ""); err != nil {
				t.Fatal(err)
			}
		}
		timed := func(what string, do func() error) {
			t.Helper()
			start := time.Now()
			if err := do(); err == nil {
				t.Errorf("%s: no error", what)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("%s took %v", what, took)
			}
		}
		store.hang.Store(true)
		timed("a check-in", func() error { _, err := m.Open(ctx, "c1", "scribe", "home", "", "x", ""); return err })
		timed("a checkpoint", func() error { return m.AddCheckpoint(ctx, last.Handle, "c1", "kept", "inbox/a.md") })
		time.Sleep(31 * time.Minute)
		timed("closing five", func() error { return m.CloseIdle(ctx) })
		if _, ok := m.Touch(ctx, last.Handle, "c1", "", ""); ok {
			t.Error("a session came back because it could not be closed")
		}

		store.hang.Store(false)
		if err := m.CloseIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if len(m.open) != 0 {
			t.Errorf("%d sessions still open", len(m.open))
		}
		list, _, err := m.Since(ctx, time.Time{}, 10, everything)
		if err != nil || len(list) != 5 {
			t.Fatalf("%d sessions, %v", len(list), err)
		}
		kept := 0
		for _, s := range list {
			kept += len(s.Checkpoints)
			if s.Closed == nil {
				t.Errorf("session = %+v, want it closed", s)
			}
		}
		if kept != 1 {
			t.Errorf("%d checkpoints stored, want the one whose first save failed", kept)
		}
	})
}

// uneven answers some writes later than ones that came after them.
type uneven struct {
	storage.Store
	n atomic.Int64
}

func (s *uneven) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	time.Sleep(time.Duration(s.n.Add(1)%2) * time.Second)
	return s.Store.Write(ctx, key, data, cond)
}

func TestTheLastSaveHasEveryCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &uneven{Store: memory.New("instance")}
		m, err := NewManager(t.Context(), store, 30*time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := m.Open(t.Context(), "c1", "scribe", "home", "", "x", "")
		if err != nil {
			t.Fatal(err)
		}
		for round := range 5 {
			var wg sync.WaitGroup
			for i := range 3 {
				wg.Go(func() {
					if err := m.AddCheckpoint(t.Context(), s.Handle, "c1", "x", fmt.Sprintf("inbox/%d-%d.md", round, i)); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			again, err := NewManager(t.Context(), store, 30*time.Minute, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := 3 * (round + 1)
			got, ok := again.Touch(t.Context(), s.Handle, "c1", "", "")
			if !ok || len(got.Checkpoints) != want || len(got.Written) != want {
				t.Errorf("round %d: %d checkpoints and %d files, %v, want %d of each", round, len(got.Checkpoints), len(got.Written), ok, want)
			}
		}
	})
}

// shelf is a store of finished sessions that exist as keys alone, so that a
// test can have very many. A record that is put there is kept as it is.
type shelf struct {
	storage.Store
	keys         []string
	lists, reads atomic.Int64
}

func keyOf(s *Session, old bool) string {
	if old {
		return prefix + s.Opened.Format(dayForm) + "/" + s.Handle + ".json"
	}
	return newKey(s)
}

// add puts n finished sessions on one day.
func (s *shelf) add(day time.Time, n int, credential string, old bool) {
	for i := range n {
		at := day.Add(time.Duration(i) * (6 * time.Hour / time.Duration(n)))
		s.keys = append(s.keys, keyOf(&Session{Handle: fmt.Sprintf("s_%08d", i), CredentialID: credential, Space: "home", Opened: at}, old))
	}
	slices.Sort(s.keys)
}

func (s *shelf) put(t *testing.T, r Session, old bool) {
	t.Helper()
	data, _ := json.Marshal(r)
	if _, err := s.Store.Write(context.Background(), keyOf(&r, old), data, storage.Always()); err != nil {
		t.Fatal(err)
	}
	s.keys = append(s.keys, keyOf(&r, old))
	slices.Sort(s.keys)
}

func (s *shelf) Read(ctx context.Context, key string) (storage.Object, error) {
	s.reads.Add(1)
	if obj, err := s.Store.Read(ctx, key); err == nil {
		return obj, nil
	}
	r, _ := parseKey(key)
	data, err := json.Marshal(Session{Handle: r.handle, CredentialID: cmp.Or(r.credential, "past"), Space: "home", Opened: r.opened, LastActivity: r.opened, Closed: &r.opened})
	return storage.Object{Data: data}, err
}

func (s *shelf) List(_ context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	s.lists.Add(1)
	at, found := slices.BinarySearch(s.keys, max(prefix, cursor))
	if found && cursor != "" {
		at++
	}
	var page storage.Page
	for ; at < len(s.keys) && strings.HasPrefix(s.keys[at], prefix); at++ {
		if len(page.Keys) == limit {
			page.Next = page.Keys[limit-1]
			break
		}
		page.Keys = append(page.Keys, s.keys[at])
	}
	return page, nil
}

func TestALongSessionOutlivesARestartAmongManyShortOnes(t *testing.T) {
	now := time.Date(2026, 1, 5, 18, 0, 0, 0, time.UTC)
	for _, old := range []bool{false, true} {
		for _, n := range []int{520, 4000} {
			t.Run(fmt.Sprintf("old keys %v, %d", old, n), func(t *testing.T) {
				store := &shelf{Store: memory.New("instance")}
				// One handle sorts before the others and one after them.
				for _, handle := range []string{"s_.", "s_f"} {
					handle = strings.ReplaceAll(handle, ".", "-")
					store.put(t, Session{Handle: handle, CredentialID: "c1", Space: "home", Opened: now.Add(-18 * time.Hour), LastActivity: now.Add(-time.Minute)}, old)
				}
				store.add(now.Add(-18*time.Hour+time.Minute), n, "c1", old)
				m, err := NewManager(context.Background(), store, 30*time.Minute, func() time.Time { return now })
				if err != nil {
					t.Fatal(err)
				}
				for _, handle := range []string{"s_-", "s_f"} {
					if _, ok := m.Touch(context.Background(), handle, "c1", "", ""); !ok {
						t.Errorf("the restart ended %s", handle)
					}
				}
			})
		}
	}
}

func TestAStartIsBounded(t *testing.T) {
	now := time.Date(2026, 1, 20, 18, 0, 0, 0, time.UTC)
	store := &shelf{Store: memory.New("instance")}
	for d := range 20 {
		store.add(time.Date(2026, 1, 1+d, 0, 0, 0, 0, time.UTC), 20_000, "c1", d%2 == 0)
	}
	if _, err := NewManager(context.Background(), store, 30*time.Minute, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if r, l := store.reads.Load(), store.lists.Load(); r > 5000 || l > 101 {
		t.Errorf("the start made %d reads and %d lists", r, l)
	}
}

// One credential has filled the month. The newest sessions of the others are
// what a view needs most.
func TestAFullMonthDoesNotHideTheNewestSessions(t *testing.T) {
	now := time.Date(2026, 1, 25, 18, 0, 0, 0, time.UTC)
	for _, old := range []bool{false, true} {
		t.Run(fmt.Sprintf("old keys %v", old), func(t *testing.T) {
			ctx := context.Background()
			store := &shelf{Store: memory.New("instance")}
			for d := range 24 {
				store.add(time.Date(2026, 1, 1+d, 0, 0, 0, 0, time.UTC), 6000, "busy", old)
			}
			m, err := NewManager(ctx, store, 30*time.Minute, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			ended := now.Add(-3 * time.Hour)
			store.put(t, Session{Handle: "s_calm", CredentialID: "calm", Space: "home", Opened: ended, LastActivity: ended, Closed: &ended}, false)
			// This one opened on a day that the listing does not reach.
			m.open["s_lead"] = &Session{Handle: "s_lead", CredentialID: "lead", Space: "home", Opened: now.AddDate(0, 0, -23), LastActivity: now}
			store.reads.Store(0)
			store.lists.Store(0)
			list, cut, err := m.Since(ctx, time.Time{}, 200, everything)
			if err != nil || !cut {
				t.Errorf("cut = %v, %v", cut, err)
			}
			got := map[string]int{}
			for _, s := range list {
				got[s.CredentialID]++
			}
			if got["calm"] != 1 || got["lead"] != 1 {
				t.Errorf("sessions by %v, want calm and lead among them", got)
			}
			if r, l := store.reads.Load(), store.lists.Load(); r > 500 || l > 101 {
				t.Errorf("%d reads and %d lists", r, l)
			}
		})
	}
}

// Few sessions over a long time take one listing a month, whatever the date.
func TestAQuietHistoryIsListedByTheMonth(t *testing.T) {
	now := time.Date(2026, 1, 25, 18, 0, 0, 0, time.UTC)
	store := &shelf{Store: memory.New("instance")}
	for d := range 200 {
		store.add(now.Truncate(24*time.Hour).AddDate(0, 0, -d), 3, "c1", false)
	}
	m, err := NewManager(context.Background(), store, 30*time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for since, want := range map[time.Time]int64{{}: 9, now.AddDate(0, 0, -3): 2, now.AddDate(0, 0, -40): 3} {
		store.lists.Store(0)
		list, _, err := m.Since(context.Background(), since, 1000, everything)
		if err != nil || len(list) == 0 || list[0].Opened.Before(since) {
			t.Errorf("since %v: %d sessions, %v", since, len(list), err)
		}
		if l := store.lists.Load(); l > want {
			t.Errorf("since %v: %d lists, want %d at most", since, l, want)
		}
	}
}
