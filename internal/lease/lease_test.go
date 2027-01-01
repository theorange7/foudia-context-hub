package lease

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestSecondHubFindsALiveLease(t *testing.T) {
	ctx := context.Background()
	store := memory.New("instance")
	clock := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }

	first, err := Acquire(ctx, store, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(ctx, store, time.Minute, now); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second hub: err = %v, want ErrHeld", err)
	}

	// A heartbeat keeps the lease live past its first expiry.
	clock = clock.Add(50 * time.Second)
	if err := first.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(50 * time.Second)
	if _, err := Acquire(ctx, store, time.Minute, now); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second hub after a heartbeat: err = %v, want ErrHeld", err)
	}

	// With no heartbeat the lease expires and another hub takes it over.
	// The first hub then learns it has lost the lease.
	clock = clock.Add(2 * time.Minute)
	second, err := Acquire(ctx, store, time.Minute, now)
	if err != nil {
		t.Fatalf("taking over an expired lease: %v", err)
	}
	if err := first.Renew(ctx); !errors.Is(err, ErrLost) {
		t.Errorf("the first hub's renew: err = %v, want ErrLost", err)
	}
	if err := first.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := second.Renew(ctx); err != nil {
		t.Errorf("the old holder's release removed the new holder's lease: %v", err)
	}

	// A clean release lets the next hub start at once.
	if err := second.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(ctx, store, time.Minute, now); err != nil {
		t.Errorf("after a release: %v", err)
	}
}
