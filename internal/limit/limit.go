// Package limit counts events per key in fixed windows.
package limit

import (
	"net/netip"
	"sync"
	"time"
)

// maxKeys is how many keys a limiter counts one by one. Past that, the rest
// share one count.
const maxKeys = 10000

// Limiter allows Max events per key in each window.
type Limiter struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu     sync.Mutex
	start  time.Time
	counts map[string]int
}

// New returns a limiter.
func New(limit int, window time.Duration, now func() time.Time) *Limiter {
	return &Limiter{max: limit, window: window, now: now}
}

// Allow counts an event. First is true for the first one it refuses in a
// window, so a flood is reported once.
func (l *Limiter) Allow(key string) (ok, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.now().Truncate(l.window); !w.Equal(l.start) || l.counts == nil {
		l.start, l.counts = w, map[string]int{}
	}
	if _, seen := l.counts[key]; !seen && len(l.counts) >= maxKeys {
		key = "other"
	}
	l.counts[key]++
	return l.counts[key] <= l.max, l.counts[key] == l.max+1
}

// Address returns the key for a network address. One subscriber holds a
// whole IPv6 /64, so its addresses share a count.
func Address(address string) string {
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() && !ip.Is4In6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return address
}

// Bucket allows each key a number of events at once, and one more for each
// interval that passes. A key that used them up waits for one interval, not
// for a whole window. It remembers every key, so it suits keys that are few,
// such as credentials.
type Bucket struct {
	burst int
	every time.Duration
	now   func() time.Time

	mu sync.Mutex
	// full is when each key has its whole burst again.
	full map[string]time.Time
}

// NewBucket returns a bucket.
func NewBucket(burst int, every time.Duration, now func() time.Time) *Bucket {
	return &Bucket{burst: burst, every: every, now: now, full: map[string]time.Time{}}
}

// Take counts an event. It reports false, and counts nothing, when the key
// has none left.
func (b *Bucket) Take(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	full := b.full[key]
	if full.Before(now) {
		full = now
	}
	full = full.Add(b.every)
	if full.Sub(now) > time.Duration(b.burst)*b.every {
		return false
	}
	b.full[key] = full
	return true
}
