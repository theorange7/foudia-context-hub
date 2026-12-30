package session

import (
	"context"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestSessionClosesAfterIdleAndSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	store := memory.New("instance")
	clock := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	m, err := NewManager(ctx, store, 30*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Open(ctx, "cred-a", "scribe", "home", "garden", "plan the beds", "")
	if err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(20 * time.Minute)
	if _, ok := m.Touch(ctx, s.Handle, "cred-b", "", ""); ok {
		t.Error("another credential used the handle")
	}
	if _, ok := m.Touch(ctx, s.Handle, "cred-a", "projects/garden/brief.md", ""); !ok {
		t.Fatal("a live session was refused")
	}
	if err := m.AddCheckpoint(ctx, s.Handle, "cred-a", "chose bed 3", "projects/garden/sessions/x.md"); err != nil {
		t.Fatal(err)
	}

	// A restart inside the idle window keeps the session open.
	clock = clock.Add(10 * time.Minute)
	m, err = NewManager(ctx, store, 30*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Touch(ctx, s.Handle, "cred-a", "", ""); !ok {
		t.Fatal("the session did not survive a restart")
	}
	last := clock

	// Thirty idle minutes close it, and the hub does that itself.
	clock = clock.Add(30 * time.Minute)
	if err := m.CloseIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Touch(ctx, s.Handle, "cred-a", "", ""); ok {
		t.Error("an idle session is still live")
	}
	all, _, err := m.Since(ctx, time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), 10, everything)
	if err != nil || len(all) != 1 {
		t.Fatalf("Since = %+v, %v", all, err)
	}
	got := all[0]
	if got.Closed == nil || !got.Closed.Equal(last.Add(30*time.Minute)) {
		t.Errorf("closed = %v, want last activity plus the timeout", got.Closed)
	}
	if len(got.Checkpoints) != 1 || got.Checkpoints[0].Text != "chose bed 3" || len(got.Written) != 1 {
		t.Errorf("session = %+v", got)
	}
	if later, _, _ := m.Since(ctx, clock.Add(time.Hour), 10, everything); len(later) != 0 {
		t.Errorf("sessions since a later time = %+v", later)
	}
}
