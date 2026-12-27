package oauth

import (
	"net/netip"
	"sync"
	"time"
)

// maxAddresses is how many addresses the limiter counts one by one. Past
// that, the rest share one count.
const maxAddresses = 10000

// limiter counts requests per address in one-minute windows.
type limiter struct {
	max int
	now func() time.Time

	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

// allow counts a request. First is true for the first one it refuses in a
// window, so a flood is logged once.
func (l *limiter) allow(address string) (ok, first bool) {
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() && !ip.Is4In6() {
		// One subscriber holds a whole /64.
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			address = p.String()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.now().Truncate(time.Minute); !w.Equal(l.window) || l.counts == nil {
		l.window, l.counts = w, map[string]int{}
	}
	if _, seen := l.counts[address]; !seen && len(l.counts) >= maxAddresses {
		address = "other"
	}
	l.counts[address]++
	return l.counts[address] <= l.max, l.counts[address] == l.max+1
}
