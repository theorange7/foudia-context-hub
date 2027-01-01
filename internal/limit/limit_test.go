package limit

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	l := New(2, time.Minute, func() time.Time { return now })
	for i, want := range []struct{ ok, first bool }{{true, false}, {true, false}, {false, true}, {false, false}} {
		if ok, first := l.Allow("a"); ok != want.ok || first != want.first {
			t.Errorf("event %d: %v %v", i+1, ok, first)
		}
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Error("one key used up another's count")
	}
	now = now.Add(time.Minute)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("the count outlived its window")
	}
	for i := range maxKeys + 100 {
		l.Allow(fmt.Sprint(i))
	}
	if len(l.counts) > maxKeys+1 {
		t.Errorf("the limiter holds %d keys", len(l.counts))
	}
}

func TestAddress(t *testing.T) {
	if Address("2001:db8:1:2::1") != Address("2001:db8:1:2:ffff::9") {
		t.Error("two addresses in one /64 are counted apart")
	}
	if Address("192.0.2.1") == Address("192.0.2.2") || Address("::ffff:192.0.2.1") == Address("::ffff:192.0.2.2") {
		t.Error("two IPv4 addresses share a count")
	}
}

func TestBucket(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	b := NewBucket(3, time.Minute, func() time.Time { return now })
	take := func(key string, want int) {
		t.Helper()
		got := 0
		for range 10 {
			if b.Take(key) {
				got++
			}
		}
		if got != want {
			t.Errorf("%s took %d, want %d", key, got, want)
		}
	}
	take("a", 3)
	take("b", 3)
	now = now.Add(59 * time.Second)
	take("a", 0)
	now = now.Add(time.Second)
	take("a", 1)
	now = now.Add(time.Hour)
	take("a", 3)
}
