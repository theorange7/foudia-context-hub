package lease

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// flaky loses the answers of writes that land, or refuses them all.
type flaky struct {
	storage.Store
	lost, down bool
}

func (f *flaky) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if f.down {
		return "", errors.New("connection refused")
	}
	v, err := f.Store.Write(ctx, key, data, cond)
	if f.lost && err == nil {
		f.lost = false
		return "", errors.New("connection reset")
	}
	return v, err
}

func TestALostAnswerDoesNotLoseTheLease(t *testing.T) {
	ctx := context.Background()
	store := &flaky{Store: memory.New("instance")}
	l, err := Acquire(ctx, store, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.lost = true
	if err := l.Renew(ctx); err == nil || errors.Is(err, ErrLost) {
		t.Fatalf("renew with a lost answer: err = %v, want a plain failure", err)
	}
	if err := l.Renew(ctx); err != nil {
		t.Errorf("the renew after it: %v", err)
	}
}

func TestHeartbeatStopsBeforeTheLeaseRunsOut(t *testing.T) {
	const ttl = 1200 * time.Millisecond
	store := &flaky{Store: memory.New("instance")}
	start := time.Now()
	l, err := Acquire(context.Background(), store, ttl, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.down = true
	if err := l.Heartbeat(context.Background(), ttl/3); !errors.Is(err, ErrLost) {
		t.Fatalf("err = %v, want ErrLost", err)
	}
	if took := time.Since(start); took >= ttl {
		t.Errorf("stopped after %v, with a lease of %v", took, ttl)
	}
}
