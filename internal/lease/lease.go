// Package lease keeps one hub writing to an instance. The hub takes a lease
// object in the instance container with a create-if-absent write and renews
// it with a heartbeat. A second hub that finds a live lease must exit.
package lease

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Key is where the lease lives in the instance container.
const Key = "lease.json"

// ErrHeld means another hub holds a live lease.
var ErrHeld = errors.New("lease: another hub holds a live lease on this instance")

// ErrLost means this hub's lease was taken or removed.
var ErrLost = errors.New("lease: lost")

type record struct {
	Holder  string    `json:"holder"`
	Expires time.Time `json:"expires"`
}

// Lease is a held lease.
type Lease struct {
	store  storage.Store
	holder string
	ttl    time.Duration
	now    func() time.Time

	mu      sync.Mutex
	version storage.VersionToken
}

// Acquire takes the lease. It returns ErrHeld when another holder's lease
// has not expired. An expired lease is taken over.
func Acquire(ctx context.Context, store storage.Store, ttl time.Duration, now func() time.Time) (*Lease, error) {
	if now == nil {
		now = time.Now
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	l := &Lease{store: store, holder: hex.EncodeToString(b), ttl: ttl, now: now}
	data, _ := json.Marshal(record{Holder: l.holder, Expires: now().UTC().Add(ttl)})

	v, err := store.Write(ctx, Key, data, storage.IfAbsent())
	if err == nil {
		l.version = v
		return l, nil
	}
	if !errors.Is(err, storage.ErrPrecondition) {
		return nil, fmt.Errorf("lease: acquire: %w", err)
	}
	obj, err := store.Read(ctx, Key)
	if err != nil {
		return nil, fmt.Errorf("lease: read: %w", err)
	}
	var cur record
	if err := json.Unmarshal(obj.Data, &cur); err == nil && now().Before(cur.Expires) {
		return nil, ErrHeld
	}
	// The lease expired. Take it over only if nobody else has since.
	v, err = store.Write(ctx, Key, data, storage.IfVersion(obj.Version))
	if errors.Is(err, storage.ErrPrecondition) {
		return nil, ErrHeld
	}
	if err != nil {
		return nil, fmt.Errorf("lease: take over: %w", err)
	}
	l.version = v
	return l, nil
}

// AcquireWithin is Acquire for a host that runs one hub at a time. There a
// live lease is most likely the last hub's, killed before it could give the
// lease up, so it waits for that one to run out. A hub that is really
// running renews its lease, and this returns ErrHeld when wait is over.
func AcquireWithin(ctx context.Context, store storage.Store, ttl, wait, every time.Duration) (*Lease, error) {
	deadline := time.Now().Add(wait)
	for {
		l, err := Acquire(ctx, store, ttl, nil)
		if !errors.Is(err, ErrHeld) || time.Now().After(deadline) {
			return l, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(every):
		}
	}
}

// Renew extends the lease. It returns ErrLost when the lease object is no
// longer this holder's.
func (l *Lease) Renew(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	data, _ := json.Marshal(record{Holder: l.holder, Expires: l.now().UTC().Add(l.ttl)})
	v, err := l.store.Write(ctx, Key, data, storage.IfVersion(l.version))
	if errors.Is(err, storage.ErrPrecondition) {
		return ErrLost
	}
	if err != nil {
		return fmt.Errorf("lease: renew: %w", err)
	}
	l.version = v
	return nil
}

// Heartbeat renews the lease every interval until ctx ends. It returns
// ErrLost if the lease is lost, or if renewing has failed for a whole
// lease lifetime, because another hub may then take over.
func (l *Lease) Heartbeat(ctx context.Context, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastOK := l.now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			err := l.Renew(ctx)
			switch {
			case err == nil:
				lastOK = l.now()
			case errors.Is(err, ErrLost), l.now().Sub(lastOK) >= l.ttl:
				return ErrLost
			}
		}
	}
}

// Release gives the lease up if this holder still has it.
func (l *Lease) Release(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	obj, err := l.store.Read(ctx, Key)
	if err != nil {
		return nil
	}
	var cur record
	if json.Unmarshal(obj.Data, &cur) != nil || cur.Holder != l.holder {
		return nil
	}
	return l.store.Delete(ctx, Key)
}
