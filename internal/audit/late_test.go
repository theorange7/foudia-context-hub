package audit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// late wraps a store that can lose a write and finish it later. While
// abandon is set, a write returns an error, a read of its key says not
// found, and land carries the write out. While hang is set, every call
// waits for its context to end.
type late struct {
	storage.Store
	abandon bool
	hang    bool
	// before runs ahead of the next write.
	before func()
	held   []func() error
	last   string
}

func (s *late) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if s.hang {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if fn := s.before; fn != nil {
		s.before = nil
		fn()
	}
	if s.abandon && s.last == string(data) {
		// Another try at a record that is held already.
		return "", errNetwork
	}
	if s.abandon {
		s.last = string(data)
		s.held = append(s.held, func() error {
			_, err := s.Store.Write(context.Background(), key, data, cond)
			return err
		})
		return "", errNetwork
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return s.Store.Write(ctx, key, data, cond)
}

func (s *late) Read(ctx context.Context, key string) (storage.Object, error) {
	if s.hang {
		<-ctx.Done()
		return storage.Object{}, ctx.Err()
	}
	return s.Store.Read(ctx, key)
}

// land finishes the nth abandoned write and reports whether it took its key.
func (s *late) land(n int) bool { return s.held[n]() == nil }

func openLate(t *testing.T) (*late, *Chain) {
	t.Helper()
	store := &late{Store: memory.New("space")}
	chain, err := Open(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	return store, chain
}

// abandon appends one record for each alias, and the store loses them all.
func abandon(t *testing.T, store *late, chain *Chain, aliases ...string) {
	t.Helper()
	store.abandon = true
	for _, alias := range aliases {
		if _, err := chain.Append(context.Background(), Record{Alias: alias, Event: "write", Outcome: "ok"}); err == nil {
			t.Fatal("append succeeded although the record is not in the store")
		}
	}
	store.abandon = false
}

// aliases verifies the chain in the store and reads it, oldest first.
func aliases(t *testing.T, store storage.Store) (out string) {
	t.Helper()
	ctx := context.Background()
	if _, err := Verify(ctx, store); err != nil {
		t.Fatalf("verify: %v", err)
	}
	chain, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= chain.Last(); seq++ {
		r, err := chain.Read(ctx, seq)
		if err != nil {
			t.Fatal(err)
		}
		out += r.Alias + " "
	}
	return out
}

func TestARecordThatLandsLateIsAccountedFor(t *testing.T) {
	tests := []struct {
		name string
		lost []string
		// lands is the abandoned write that lands, and during says that it
		// lands while the next append is on its way to the store.
		lands  int
		during bool
		want   string
	}{
		{"before the next append", []string{"a"}, 0, false, "a next after "},
		{"during the next append", []string{"a"}, 0, true, "a next after "},
		{"the first of several", []string{"a", "b", "c"}, 0, false, "a next after "},
		{"the second of several", []string{"a", "b", "c"}, 1, true, "b next after "},
		{"the last of several", []string{"a", "b", "c"}, 2, true, "c next after "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store, chain := openLate(t)
			abandon(t, store, chain, tt.lost...)
			land := func() {
				if !store.land(tt.lands) {
					t.Error("the abandoned write did not land")
				}
			}
			if tt.during {
				store.before = land
			} else {
				land()
			}
			for i, alias := range []string{"next", "after"} {
				r, err := chain.Append(ctx, Record{Alias: alias, Outcome: "ok"})
				if err != nil {
					t.Fatalf("append %s: %v", alias, err)
				}
				if r.Seq != uint64(i+2) || r.LastWrite != 1 {
					t.Errorf("%s has seq %d and last write %d, want %d and 1", alias, r.Seq, r.LastWrite, i+2)
				}
			}
			for i := range store.held {
				if store.land(i) {
					t.Errorf("abandoned write %d landed over another record", i)
				}
			}
			if got := aliases(t, store); got != tt.want {
				t.Errorf("chain = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestARecordThatNeverLandsLeavesNoTrace(t *testing.T) {
	store, chain := openLate(t)
	abandon(t, store, chain, "a", "b")
	if r, err := chain.Append(context.Background(), Record{Alias: "next", Outcome: "ok"}); err != nil || r.Seq != 1 || r.LastWrite != 0 {
		t.Fatalf("append = %+v, %v, want seq 1", r, err)
	}
	if store.land(0) || store.land(1) {
		t.Error("an abandoned record landed over the one that took its place")
	}
	if got := aliases(t, store); got != "next " {
		t.Errorf("chain = %q", got)
	}
}

func TestSettleDecidesWhatBecameOfARecord(t *testing.T) {
	filler := Record{Alias: "filler", Outcome: "ok"}
	tests := []struct {
		name string
		lost []string
		// land runs at the given moment, if any.
		before, during bool
		want           string
	}{
		{"nothing was lost", nil, false, false, ""},
		{"it is there", []string{"a"}, true, false, "a "},
		{"it lands as the filler is sent", []string{"a"}, false, true, "a filler "},
		{"it is not there", []string{"a", "b"}, false, false, "filler "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, chain := openLate(t)
			abandon(t, store, chain, tt.lost...)
			if tt.before {
				store.land(0)
			}
			if tt.during {
				store.before = func() { store.land(0) }
			}
			if err := chain.Settle(context.Background(), filler); err != nil {
				t.Fatal(err)
			}
			for i := range store.held {
				if store.land(i) {
					t.Errorf("abandoned write %d landed after Settle", i)
				}
			}
			if got := aliases(t, store); got != tt.want {
				t.Errorf("chain = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAnotherWritersRecordIsStillABreak(t *testing.T) {
	for _, lost := range [][]string{nil, {"a"}, {"a", "b"}} {
		ctx := context.Background()
		store, chain := openLate(t)
		abandon(t, store, chain, lost...)
		other, err := Open(ctx, store)
		if err != nil {
			t.Fatal(err)
		}
		// It differs from the record this chain gave up on in one field.
		if _, err := other.Append(ctx, Record{Alias: "a", Event: "write", Outcome: "refused"}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := chain.Append(ctx, Record{Alias: "next", Outcome: "ok"}); !errors.Is(err, ErrBroken) {
				t.Errorf("append after %d lost records = %v, want ErrBroken", len(lost), err)
			}
		}
		if got := chain.Last(); got != 0 {
			t.Errorf("the chain moved to %d past a record it did not write", got)
		}
	}
}

func TestReopenAfterALateLanding(t *testing.T) {
	store, chain := openLate(t)
	abandon(t, store, chain, "a")
	store.land(0)
	reopened, err := Open(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.LastWrite() != 1 {
		t.Errorf("last write = %d, want the record that landed late", reopened.LastWrite())
	}
	if _, err := reopened.Append(context.Background(), Record{Alias: "next", Outcome: "ok"}); err != nil {
		t.Fatal(err)
	}
	if got := aliases(t, store); got != "a next " {
		t.Errorf("chain = %q", got)
	}
}

func TestACallerCannotInterruptAnAppend(t *testing.T) {
	store, chain := openLate(t)
	ctx, cancel := context.WithCancel(context.Background())
	store.before = cancel
	if _, err := chain.Append(ctx, Record{Alias: "a", Outcome: "ok"}); err != nil {
		t.Fatalf("append cancelled on its way to the store: %v", err)
	}
	if _, err := chain.Append(ctx, Record{Alias: "b", Outcome: "ok"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("append on a cancelled context = %v, want context.Canceled", err)
	}
	if got := aliases(t, store); got != "a " {
		t.Errorf("chain = %q, want the first record only", got)
	}
}

func TestAStoreThatHangsDoesNotHoldTheChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, chain := openLate(t)
		store.hang = true
		for range 2 {
			start := time.Now()
			if _, err := chain.Append(context.Background(), Record{Alias: "a", Outcome: "ok"}); err == nil {
				t.Fatal("append succeeded on a store that hangs")
			}
			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("append took %v", took)
			}
		}
		store.hang = false
		if _, err := chain.Append(context.Background(), Record{Alias: "next", Outcome: "ok"}); err != nil {
			t.Fatalf("append after the store came back: %v", err)
		}
		if got := aliases(t, store); got != "next " {
			t.Errorf("chain = %q", got)
		}
	})
}
