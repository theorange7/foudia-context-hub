// Package audit keeps append-only chains of records. Each record carries the
// fingerprint of the record before it, so a gap or an edit shows.
package audit

import (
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
	BaseFP     string    `json:"base_fingerprint,omitempty"`
	NewFP      string    `json:"new_fingerprint,omitempty"`
	Outcome    string    `json:"outcome"`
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

	mu   sync.Mutex
	next uint64
	prev string
}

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
			c.next += uint64(n)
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
		c.prev = Fingerprint(obj.Data)
	}
	return c, nil
}

// Append stamps the record with its sequence number and the fingerprint of
// the record before it, and writes it create-only.
func (c *Chain) Append(ctx context.Context, r Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r.Seq = c.next
	r.Prev = c.prev
	data, err := json.Marshal(r)
	if err != nil {
		return Record{}, fmt.Errorf("audit: encode: %w", err)
	}
	if _, err := c.store.Write(ctx, key(r.Seq), data, storage.IfAbsent()); err != nil {
		return Record{}, fmt.Errorf("audit: append %d: %w", r.Seq, err)
	}
	c.next++
	c.prev = Fingerprint(data)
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
