// Package audit keeps append-only chains of records. Each record carries the
// fingerprint of the record before it, so a gap or an edit shows.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Prefix is where a chain lives inside its container.
const Prefix = "audit/"

// Record is one call to the hub, read or write, allowed or refused.
type Record struct {
	Seq        uint64    `json:"seq"`
	Time       time.Time `json:"time"`
	Credential string    `json:"credential,omitempty"`
	Alias      string    `json:"alias,omitempty"`
	Session    string    `json:"session,omitempty"`
	Tool       string    `json:"tool,omitempty"`
	Event      string    `json:"event,omitempty"`
	Path       string    `json:"path,omitempty"`
	// Detail says what an instance event changed, such as a grant.
	Detail  string `json:"detail,omitempty"`
	BaseFP  string `json:"base_fingerprint,omitempty"`
	NewFP   string `json:"new_fingerprint,omitempty"`
	Outcome string `json:"outcome"`
	// LastWrite is the sequence number of the newest write or remove record
	// before this one, so a start-up can find it without walking the chain.
	LastWrite uint64 `json:"last_write,omitempty"`
	// Prev is the fingerprint of the record before this one. The first
	// record has an empty Prev.
	Prev string `json:"prev"`
}

// Fingerprint is the SHA-256 of a record's stored bytes, in hex.
func Fingerprint(stored []byte) string {
	sum := sha256.Sum256(stored)
	return hex.EncodeToString(sum[:])
}

func key(seq uint64) string { return fmt.Sprintf("%s%016d.json", Prefix, seq) }

// Chain appends records to one container. It is safe for concurrent use and
// assumes it is the only writer, which the hub's lease guarantees.
type Chain struct {
	store storage.Store

	mu        sync.Mutex
	next      uint64
	prev      string
	lastWrite uint64
	// pending is a record whose append failed without an answer that says
	// whether it landed. It is settled before the next append.
	pending []byte
}

func changesFile(r Record) bool { return r.Event == "write" || r.Event == "remove" }

// Open reads the tail of the chain in store.
func Open(ctx context.Context, store storage.Store) (*Chain, error) {
	c := &Chain{store: store, next: 1}
	var last string
	cursor := ""
	for {
		page, err := store.List(ctx, Prefix, cursor, 1000)
		if err != nil {
			return nil, fmt.Errorf("audit: list: %w", err)
		}
		if n := len(page.Keys); n > 0 {
			last = page.Keys[n-1]
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if last != "" {
		obj, err := store.Read(ctx, last)
		if err != nil {
			return nil, fmt.Errorf("audit: read tail: %w", err)
		}
		var r Record
		if err := json.Unmarshal(obj.Data, &r); err != nil || last != key(r.Seq) {
			return nil, fmt.Errorf("%w: the newest record, %s, does not parse", ErrBroken, last)
		}
		c.advance(r, obj.Data)
	}
	return c, nil
}

// advance moves the tail past a record that is in the store.
func (c *Chain) advance(r Record, stored []byte) {
	c.next = r.Seq + 1
	c.prev = Fingerprint(stored)
	c.lastWrite = r.LastWrite
	if changesFile(r) {
		c.lastWrite = r.Seq
	}
	c.pending = nil
}

// settle finds out whether the pending record landed. The caller holds the
// lock.
func (c *Chain) settle(ctx context.Context) error {
	if c.pending == nil {
		return nil
	}
	obj, err := c.store.Read(ctx, key(c.next))
	switch {
	case errors.Is(err, storage.ErrNotFound):
		c.pending = nil
		return nil
	case err != nil:
		return fmt.Errorf("audit: settle %d: %w", c.next, err)
	case !bytes.Equal(obj.Data, c.pending):
		return fmt.Errorf("%w: record %d was written by another writer", ErrBroken, c.next)
	}
	var r Record
	if err := json.Unmarshal(obj.Data, &r); err != nil {
		return fmt.Errorf("audit: settle %d: %w", c.next, err)
	}
	c.advance(r, obj.Data)
	return nil
}

// Settle finds out whether a record whose append failed landed after all.
func (c *Chain) Settle(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settle(ctx)
}

// LastWrite returns the sequence number of the newest record that changed a
// file, or 0 when there is none.
func (c *Chain) LastWrite() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastWrite
}

// Append stamps the record with its sequence number and the fingerprint of
// the record before it, and writes it create-only. When the store's answer
// is lost, Append reads the key back to learn whether the record landed.
func (c *Chain) Append(ctx context.Context, r Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.settle(ctx); err != nil {
		return Record{}, err
	}
	r.Seq, r.Prev, r.LastWrite = c.next, c.prev, c.lastWrite
	data, err := json.Marshal(r)
	if err != nil {
		return Record{}, fmt.Errorf("audit: encode: %w", err)
	}
	if _, err := c.store.Write(ctx, key(r.Seq), data, storage.IfAbsent()); err != nil {
		c.pending = data
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if serr := c.settle(check); serr == nil && c.next == r.Seq+1 {
			return r, nil
		}
		return Record{}, fmt.Errorf("audit: append %d: %w", r.Seq, err)
	}
	c.advance(r, data)
	return r, nil
}

// ErrBroken is returned by Verify when a chain has a gap or an edit.
var ErrBroken = errors.New("audit: chain broken")

// Verify walks the chain in store and returns the number of records. On the
// first break it returns the sequence number where the break is and an error
// that wraps ErrBroken.
func Verify(ctx context.Context, store storage.Store) (count uint64, err error) {
	prev := ""
	want := uint64(1)
	cursor := ""
	for {
		page, err := store.List(ctx, Prefix, cursor, 1000)
		if err != nil {
			return want - 1, fmt.Errorf("audit: list: %w", err)
		}
		for _, k := range page.Keys {
			if k != key(want) {
				return want, fmt.Errorf("%w: expected record %d, found %s", ErrBroken, want, k)
			}
			obj, err := store.Read(ctx, k)
			if err != nil {
				return want, fmt.Errorf("audit: read %s: %w", k, err)
			}
			var r Record
			if err := json.Unmarshal(obj.Data, &r); err != nil {
				return want, fmt.Errorf("%w: record %d does not parse", ErrBroken, want)
			}
			if r.Seq != want || r.Prev != prev {
				return want, fmt.Errorf("%w: record %d does not follow the record before it", ErrBroken, want)
			}
			prev = Fingerprint(obj.Data)
			want++
		}
		if page.Next == "" {
			return want - 1, nil
		}
		cursor = page.Next
	}
}

// Last returns the sequence number of the newest record, or 0 for an empty
// chain.
func (c *Chain) Last() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.next - 1
}

// Read returns the record with the given sequence number.
func (c *Chain) Read(ctx context.Context, seq uint64) (Record, error) {
	obj, err := c.store.Read(ctx, key(seq))
	if err != nil {
		return Record{}, fmt.Errorf("audit: read %d: %w", seq, err)
	}
	var r Record
	if err := json.Unmarshal(obj.Data, &r); err != nil {
		return Record{}, fmt.Errorf("audit: record %d: %w", seq, err)
	}
	return r, nil
}

// Backwards calls fn for each record from the newest to the oldest, and
// stops when fn returns false.
func (c *Chain) Backwards(ctx context.Context, fn func(Record) bool) error {
	for seq := c.Last(); seq >= 1; seq-- {
		r, err := c.Read(ctx, seq)
		if err != nil {
			return err
		}
		if !fn(r) {
			return nil
		}
	}
	return nil
}
