// Package storage defines the contract between the hub and a backing store.
//
// The hub reaches storage through five calls: Read, Write, List, Delete and
// Describe. Vendor types stay inside each adapter.
package storage

import (
	"context"
	"errors"
)

// VersionToken is the store's own version of an object, such as an ETag or a
// generation number. It never leaves the hub. Agents see the SHA-256
// fingerprint of a file's text instead.
type VersionToken string

var (
	// ErrNotFound means the key does not exist.
	ErrNotFound = errors.New("storage: not found")
	// ErrPrecondition means a conditional write lost: the key already exists,
	// or its version token no longer matches.
	ErrPrecondition = errors.New("storage: precondition failed")
	// ErrLocked means the store's write-once lock refused an unconditional
	// write over an existing key.
	ErrLocked = errors.New("storage: refused by the write-once lock")
	// ErrCursor means a listing's cursor did not come from this store.
	ErrCursor = errors.New("storage: not a cursor from this store")
)

// Condition says when a write may land.
type Condition struct {
	kind    condKind
	version VersionToken
}

type condKind int

const (
	condAlways condKind = iota
	condIfAbsent
	condIfVersion
)

// Always writes whatever is there.
func Always() Condition { return Condition{kind: condAlways} }

// IfAbsent writes only if the key does not exist.
func IfAbsent() Condition { return Condition{kind: condIfAbsent} }

// IfVersion writes only if the key still has the given version token.
func IfVersion(v VersionToken) Condition { return Condition{kind: condIfVersion, version: v} }

// IsAlways reports whether the write is unconditional.
func (c Condition) IsAlways() bool { return c.kind == condAlways }

// IsIfAbsent reports whether the write is create-only.
func (c Condition) IsIfAbsent() bool { return c.kind == condIfAbsent }

// Version returns the token of an IfVersion condition.
func (c Condition) Version() (VersionToken, bool) { return c.version, c.kind == condIfVersion }

// Object is the result of a read.
type Object struct {
	Data    []byte
	Version VersionToken
}

// Page is one page of a listing.
type Page struct {
	Keys []string
	// Next is the cursor for the following page, or empty at the end. Only
	// the store can read it.
	Next string
}

// Lock describes the write-once protection a store really enforces.
type Lock struct {
	// Kind is "none", "prefix" or "container".
	Kind string
	// Prefixes lists the locked prefixes when Kind is "prefix".
	Prefixes []string
	// Removable is true when an account holder can lift the lock.
	Removable bool
}

// Description reports what a store enforces.
type Description struct {
	Adapter   string
	Container string
	Lock      Lock
	// Verified is true once the conformance suite has passed against the
	// live service for this adapter.
	Verified bool
}

// Store is one container in a backing store.
//
// A read right after a write returns that write. Keys are ASCII. A
// listing returns each key once, in ascending byte order with one exception:
// a store may place a key after longer keys that begin with it, as R2 does.
// Keys of one fixed width are always in order.
type Store interface {
	Read(ctx context.Context, key string) (Object, error)
	Write(ctx context.Context, key string, data []byte, cond Condition) (VersionToken, error)
	List(ctx context.Context, prefix, cursor string, limit int) (Page, error)
	Delete(ctx context.Context, key string) error
	Describe(ctx context.Context) (Description, error)
}
