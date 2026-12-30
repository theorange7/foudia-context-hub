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
	"slices"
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
	// Device and App say where a call came from: the owner's label for the
	// computer, and what the program calls itself. No agent sees them.
	Device  string `json:"device,omitempty"`
	App     string `json:"app,omitempty"`
	Session string `json:"session,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Event   string `json:"event,omitempty"`
	Path    string `json:"path,omitempty"`
	// Detail says what an instance event changed, such as a grant. On a
	// supersede record it is the path of the newer entry.
	Detail  string `json:"detail,omitempty"`
	BaseFP  string `json:"base_fingerprint,omitempty"`
	NewFP   string `json:"new_fingerprint,omitempty"`
	Outcome string `json:"outcome"`
	// Commit is what the notebook needs to finish the write this record
	// commits, should the hub stop part way.
	Commit json.RawMessage `json:"commit,omitempty"`
	// LastWrite is the sequence number of the newest write, remove or
	// supersede record before this one, so a start-up can find it without
	// walking the chain.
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

// callLimit bounds each call to the store that is made under a chain's lock,
// so a store that hangs does not hold the lock for ever. A record is under a
// few kilobytes, and a store that works answers in far less.
const callLimit = 10 * time.Second

// maxTried is how many abandoned records a chain remembers. A store that
// refuses writes for a long time makes more, and by then the oldest can no
// longer land.
const maxTried = 1024

// Chain appends records to one container. It is safe for concurrent use and
// assumes it is the only writer, which the hub's lease guarantees.
type Chain struct {
	store storage.Store

	mu        sync.Mutex
	next      uint64
	prev      string
	lastWrite uint64
	// tried has the fingerprint of every record sent for the sequence
	// number next that is not known to have landed. The store can finish
	// such a write after a read said that the key is free, so each one is
	// remembered until a record has the key. Then the others never land,
	// because a record is written create-only.
	tried []string
}

// changesFile reports whether a change to a file or its stamp follows the
// record.
func changesFile(r Record) bool {
	return r.Event == "write" || r.Event == "remove" || r.Event == "supersede"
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
	c.tried = nil
}

// settle moves past a record whose append failed, if it landed after all.
// Only the exact bytes that this chain sent count as its own. The caller
// holds the lock.
func (c *Chain) settle(ctx context.Context) error {
	if len(c.tried) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	obj, err := c.store.Read(ctx, key(c.next))
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("audit: settle %d: %w", c.next, err)
	case !slices.Contains(c.tried, Fingerprint(obj.Data)):
		return fmt.Errorf("%w: record %d was written by another writer", ErrBroken, c.next)
	}
	var r Record
	if err := json.Unmarshal(obj.Data, &r); err != nil {
		return fmt.Errorf("audit: settle %d: %w", c.next, err)
	}
	c.advance(r, obj.Data)
	return nil
}

// Settle decides what became of the records whose append failed. When it
// returns nil, each of them has landed or never will. If none is in the
// store, Settle appends the filler to take the key they were sent for.
func (c *Chain) Settle(ctx context.Context, filler Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.settle(ctx); err != nil || len(c.tried) == 0 {
		return err
	}
	_, err := c.append(ctx, filler)
	return err
}

// LastWrite returns the sequence number of the newest record that changed a
// file or its stamp, or 0 when there is none.
func (c *Chain) LastWrite() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastWrite
}

// Append stamps the record with its sequence number and the fingerprint of
// the record before it, and writes it create-only. When the store's answer
// is lost, Append reads the key back to learn whether the record landed.
//
// A context that has ended stops Append before it writes. From then on the
// caller cannot interrupt it, because a write that is cut off can still
// land later.
func (c *Chain) Append(ctx context.Context, r Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.settle(ctx); err != nil {
		return Record{}, err
	}
	if err := ctx.Err(); err != nil {
		return Record{}, fmt.Errorf("audit: append: %w", err)
	}
	return c.append(ctx, r)
}

// append writes the record at the tail. The caller holds the lock.
func (c *Chain) append(ctx context.Context, r Record) (Record, error) {
	ctx = context.WithoutCancel(ctx)
	for {
		r.Seq, r.Prev, r.LastWrite = c.next, c.prev, c.lastWrite
		data, err := json.Marshal(r)
		if err != nil {
			return Record{}, fmt.Errorf("audit: encode: %w", err)
		}
		if err = c.write(ctx, r.Seq, data); err == nil {
			c.advance(r, data)
			return r, nil
		}
		sent := Fingerprint(data)
		c.tried = append(c.tried, sent)
		if len(c.tried) > maxTried {
			c.tried = c.tried[1:]
		}
		serr := c.settle(ctx)
		switch {
		case errors.Is(serr, ErrBroken):
			return Record{}, serr
		case c.next == r.Seq:
			return Record{}, fmt.Errorf("audit: append %d: %w", r.Seq, err)
		case c.prev == sent:
			return r, nil
		}
		// An earlier record landed late and has the key, so this one goes
		// after it. That happens once at most: no other record is open now.
	}
}

func (c *Chain) write(ctx context.Context, seq uint64, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	return storage.Create(ctx, c.store, key(seq), data)
}

// ErrBroken means that a chain has a gap or an edit, or that another writer
// wrote to it.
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

// Writes calls fn for each record that changed a file or its stamp, from the
// newest to the first one after the given sequence number, and stops when fn
// returns false. It follows LastWrite, so it reads no record of a read or a
// refusal.
func (c *Chain) Writes(ctx context.Context, after uint64, fn func(Record) bool) error {
	for seq := c.LastWrite(); seq > after; {
		r, err := c.Read(ctx, seq)
		if err != nil {
			return err
		}
		if !fn(r) {
			return nil
		}
		if r.LastWrite >= seq {
			return fmt.Errorf("%w: record %d points forward", ErrBroken, seq)
		}
		seq = r.LastWrite
	}
	return nil
}
