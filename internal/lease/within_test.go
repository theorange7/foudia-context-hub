package lease_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/lease"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestAcquireWithinOutlastsADeadHub(t *testing.T) {
	store := memory.New("instance")
	if _, err := lease.Acquire(t.Context(), store, 300*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	// The first hub was killed: it neither renews nor releases.
	if _, err := lease.AcquireWithin(t.Context(), store, time.Minute, 5*time.Second, 20*time.Millisecond); err != nil {
		t.Errorf("after the lease ran out: %v", err)
	}
}

func TestAcquireWithinYieldsToALiveHub(t *testing.T) {
	store := memory.New("instance")
	l, err := lease.Acquire(t.Context(), store, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() { _ = l.Heartbeat(ctx, 40*time.Millisecond) }()
	if _, err := lease.AcquireWithin(t.Context(), store, time.Minute, 600*time.Millisecond, 20*time.Millisecond); !errors.Is(err, lease.ErrHeld) {
		t.Errorf("against a live hub: %v", err)
	}
}
