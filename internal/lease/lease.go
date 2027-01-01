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
	expires time.Time
}

// mine adopts the stored lease if this holder wrote it. A write whose answer
// was lost may have landed, and then the store holds a version this holder
// has not seen.
func (l *Lease) mine(ctx context.Context) (bool, error) {
	obj, err := l.store.Read(ctx, Key)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cur record
	if json.Unmarshal(obj.Data, &cur) != nil || cur.Holder != l.holder {
		return false, nil
	}
	l.version, l.expires = obj.Version, cur.Expires
	return true, nil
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
	l.expires = now().UTC().Add(ttl)
	data, _ := json.Marshal(record{Holder: l.holder, Expires: l.expires})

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
	expires := l.now().UTC().Add(l.ttl)
	data, _ := json.Marshal(record{Holder: l.holder, Expires: expires})
	v, err := l.store.Write(ctx, Key, data, storage.IfVersion(l.version))
	if errors.Is(err, storage.ErrPrecondition) {
		held, rerr := l.mine(ctx)
		if rerr != nil {
			return fmt.Errorf("lease: renew: %w", rerr)
		}
		if !held {
			return ErrLost
		}
		v, err = l.store.Write(ctx, Key, data, storage.IfVersion(l.version))
		if errors.Is(err, storage.ErrPrecondition) {
			return ErrLost
		}
	}
	if err != nil {
		return fmt.Errorf("lease: renew: %w", err)
	}
	l.version, l.expires = v, expires
	return nil
}

// left is how long this hub may go on without a renewal. It stops a sixth of
// a lifetime early, so that its last writes end before another hub can start.
func (l *Lease) left() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.expires.Sub(l.now()) - l.ttl/6
}

// Heartbeat renews the lease every interval until ctx ends, and sooner after
// a failure. It returns ErrLost if the lease is lost, or shortly before it
// runs out unrenewed, because another hub may then take over.
func (l *Lease) Heartbeat(ctx context.Context, interval time.Duration) error {
	wait := interval
	for {
		timer := time.NewTimer(min(wait, max(l.left(), 0)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		left := l.left()
		if left <= 0 {
			return ErrLost
		}
		try, cancel := context.WithTimeout(ctx, left)
		err := l.Renew(try)
		cancel()
		switch {
		case err == nil:
			wait = interval
		case errors.Is(err, ErrLost):
			return ErrLost
		default:
			wait = interval / 4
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
