package session

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func everything(string, string) bool { return true }

func TestKeySaysWhatTheSessionIs(t *testing.T) {
	at := time.Date(2026, 1, 5, 9, 30, 15, 99, time.UTC)
	for _, project := range []string{"garden", ""} {
		s := &Session{Handle: "s_12ab", CredentialID: "c1", Space: "home", Project: project, Opened: at}
		r, ok := parseKey(newKey(s))
		if !ok || r.old || r.handle != "s_12ab" || r.credential != "c1" || r.space != "home" || r.project != project || !r.opened.Equal(at.Truncate(time.Second)) {
			t.Errorf("%s reads as %+v, %v", newKey(s), r, ok)
		}
	}
	if r, ok := parseKey("sessions/2026-01-05/s_12ab.json"); !ok || !r.old || r.handle != "s_12ab" || r.opened.Format(dayForm) != "2026-01-05" {
		t.Errorf("a key of the older form reads as %+v, %v", r, ok)
	}
}

func TestShare(t *testing.T) {
	first := func(s string) string { return s[:1] }
	list := []string{"a1", "a2", "a3", "a4", "b1", "a5", "c1", "c2"}
	for n, want := range map[int]string{8: "a1 a2 a3 a4 b1 a5 c1 c2", 3: "a1 b1 c1", 6: "a1 a2 a3 b1 c1 c2", 0: ""} {
		if got := strings.Join(share(list, n, first), " "); got != want {
			t.Errorf("share of %d = %q, want %q", n, got, want)
		}
	}
}

func keys(t *testing.T, store storage.Store) []string {
	t.Helper()
	page, err := store.List(context.Background(), prefix, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	return page.Keys
}

// A session goes on under the key it was stored at, whichever form that has.
func TestASessionKeepsItsKeyAcrossARestart(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 1, 5, 23, 50, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	store := memory.New("instance")
	old := `{"handle":"s_old","credential":"c1","space":"home","intent":"x","opened":"2026-01-05T23:40:00Z","last_activity":"2026-01-05T23:40:00Z"}`
	if _, err := store.Write(ctx, "sessions/2026-01-05/s_old.json", []byte(old), storage.Always()); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ctx, store, 30*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Open(ctx, "c1", "scribe", "home", "", "y", "")
	if err != nil {
		t.Fatal(err)
	}
	before := keys(t, store)
	clock = clock.Add(15 * time.Minute)
	if m, err = NewManager(ctx, store, 30*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"s_old", s.Handle} {
		if err := m.AddCheckpoint(ctx, handle, "c1", "done", "inbox/a.md"); err != nil {
			t.Errorf("%s: %v", handle, err)
		}
	}
	clock = clock.Add(time.Hour)
	if err := m.CloseIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if after := keys(t, store); len(before) != 2 || fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("keys = %v, want %v", after, before)
	}
	list, cut, err := m.Since(ctx, clock.Add(-90*time.Minute), 10, everything)
	if err != nil || cut || len(list) != 2 {
		t.Fatalf("Since = %+v, %v, %v", list, cut, err)
	}
	for _, s := range list {
		if s.Closed == nil || len(s.Checkpoints) != 1 {
			t.Errorf("session = %+v, want it closed with its checkpoint", s)
		}
	}
}

// The hub stopped with a session open and starts long after. The view says
// that it ended, before its record does.
func TestASessionLeftOpenHasAnEnd(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	store := memory.New("instance")
	m, err := NewManager(ctx, store, 30*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Open(ctx, "c1", "scribe", "home", "", "x", ""); err != nil {
		t.Fatal(err)
	}
	ended := clock.Add(30 * time.Minute)
	clock = clock.AddDate(0, 0, 9)
	if m, err = NewManager(ctx, store, 30*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	list, _, err := m.Since(ctx, time.Time{}, 10, everything)
	if err != nil || len(list) != 1 || list[0].Closed == nil || !list[0].Closed.Equal(ended) {
		t.Errorf("Since = %+v, %v, want an end at %v", list, err, ended)
	}
}
