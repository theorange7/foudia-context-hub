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
