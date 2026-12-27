// Package conformance is the one suite every storage adapter must pass. Tests
// run it through Run, and hubctl runs the same checks through Checks. An adapter is verified once the suite passes against the live
// service. A pass against an emulator is useful and does not count.
package conformance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Check is one property the storage contract requires.
type Check struct {
	Name string
	// Run writes only under prefix, which ends in "/".
	Run func(ctx context.Context, store storage.Store, prefix string) error
}

// NewPrefix returns a fresh random prefix for one run of the checks.
func NewPrefix() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "conformance/" + hex.EncodeToString(b) + "/", nil
}

// Clean deletes what the checks wrote under prefix.
func Clean(ctx context.Context, store storage.Store, prefix string) error {
	for {
		page, err := store.List(ctx, prefix, "", 1000)
		if err != nil {
			return err
		}
		if len(page.Keys) == 0 {
			return nil
		}
		for _, k := range page.Keys {
			if err := store.Delete(ctx, k); err != nil {
				return err
			}
		}
	}
}

// Run checks store against the contract as Go subtests. It writes only
// under a fresh random prefix and deletes what it wrote, so it is safe on a
// shared container whose lock does not cover conformance/.
func Run(t *testing.T, store storage.Store) {
	t.Helper()
	prefix, err := NewPrefix()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := Clean(ctx, store, prefix); err != nil {
			t.Logf("clean up %s: %v", prefix, err)
		}
	})
	for _, c := range Checks() {
		t.Run(c.Name, func(t *testing.T) {
			if err := c.Run(ctx, store, prefix); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Checks returns the contract's checks, in order.
func Checks() []Check {
	return []Check{
		{"a read right after a write returns that write", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("raw")
			for i := 0; i < 5; i++ {
				want := []byte(fmt.Sprintf("version %d", i))
				v, err := store.Write(ctx, k, want, storage.Always())
				if err != nil {
					return fmt.Errorf("write %d: %v", i, err)
				}
				obj, err := store.Read(ctx, k)
				if err != nil {
					return fmt.Errorf("read %d: %v", i, err)
				}
				if !bytes.Equal(obj.Data, want) {
					return fmt.Errorf("read %d returned %q, want %q", i, obj.Data, want)
				}
				if v == "" || obj.Version != v {
					return fmt.Errorf("read %d version token = %q, the write returned %q", i, obj.Version, v)
				}
			}
			return nil
		}},
		{"reading a missing key reports not found", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			if _, err := store.Read(ctx, key("missing")); !errors.Is(err, storage.ErrNotFound) {
				return fmt.Errorf("err = %v, want ErrNotFound", err)
			}
			return nil
		}},
		{"a create-only write lands once", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("once")
			if _, err := store.Write(ctx, k, []byte("first"), storage.IfAbsent()); err != nil {
				return fmt.Errorf("first write: %v", err)
			}
			if _, err := store.Write(ctx, k, []byte("second"), storage.IfAbsent()); !errors.Is(err, storage.ErrPrecondition) {
				return fmt.Errorf("second write: err = %v, want ErrPrecondition", err)
			}
			obj, err := store.Read(ctx, k)
			if err != nil || string(obj.Data) != "first" {
				return fmt.Errorf("read = %q, %v, want the first write", obj.Data, err)
			}
			return nil
		}},
		{"of many racing create-only writes exactly one wins", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("race")
			const n = 8
			var wg sync.WaitGroup
			errs := make([]error, n)
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, errs[i] = store.Write(ctx, k, []byte(fmt.Sprintf("writer %d", i)), storage.IfAbsent())
				}(i)
			}
			wg.Wait()
			won := -1
			for i, err := range errs {
				switch {
				case err == nil && won >= 0:
					return fmt.Errorf("writers %d and %d both won", won, i)
				case err == nil:
					won = i
				case !errors.Is(err, storage.ErrPrecondition):
					return fmt.Errorf("writer %d: err = %v, want ErrPrecondition", i, err)
				}
			}
			if won < 0 {
				return errors.New("no writer won")
			}
			obj, err := store.Read(ctx, k)
			if want := fmt.Sprintf("writer %d", won); err != nil || string(obj.Data) != want {
				return fmt.Errorf("read = %q, %v, want %q", obj.Data, err, want)
			}
			return nil
		}},
		{"a write on a version token lands only while the token is current", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("cas")
			v1, err := store.Write(ctx, k, []byte("one"), storage.IfAbsent())
			if err != nil {
				return err
			}
			v2, err := store.Write(ctx, k, []byte("two"), storage.IfVersion(v1))
			if err != nil {
				return fmt.Errorf("write on the current token: %v", err)
			}
			if v2 == v1 {
				return fmt.Errorf("the token did not change after a write: %q", v2)
			}
			if _, err := store.Write(ctx, k, []byte("stale"), storage.IfVersion(v1)); !errors.Is(err, storage.ErrPrecondition) {
				return fmt.Errorf("write on a stale token: err = %v, want ErrPrecondition", err)
			}
			if _, err := store.Write(ctx, key("cas-missing"), []byte("x"), storage.IfVersion(v1)); !errors.Is(err, storage.ErrPrecondition) {
				return fmt.Errorf("write on a token for a missing key: err = %v, want ErrPrecondition", err)
			}
			obj, err := store.Read(ctx, k)
			if err != nil || string(obj.Data) != "two" || obj.Version != v2 {
				return fmt.Errorf("read = %q, %q, %v", obj.Data, obj.Version, err)
			}
			return nil
		}},
		{"list returns a prefix in key order, in pages", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			names := []string{"list/b", "list/a/2", "list/a/1", "list/c", "list/a/10", "list/Z", "list/0", "listing"}
			var want []string
			for _, n := range names {
				if _, err := store.Write(ctx, key(n), []byte(n), storage.IfAbsent()); err != nil {
					return err
				}
				if n != "listing" {
					want = append(want, key(n))
				}
			}
			sort.Strings(want)
			var got []string
			cursor := ""
			pages := 0
			for {
				page, err := store.List(ctx, key("list/"), cursor, 3)
				if err != nil {
					return err
				}
				if len(page.Keys) > 3 {
					return fmt.Errorf("a page holds %d keys, over the limit of 3", len(page.Keys))
				}
				got = append(got, page.Keys...)
				pages++
				if page.Next == "" {
					break
				}
				if pages > len(names) {
					return errors.New("list does not end")
				}
				cursor = page.Next
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				return fmt.Errorf("list =\n%v\nwant\n%v", got, want)
			}
			if pages < 3 {
				return fmt.Errorf("list used %d pages for 7 keys at 3 a page", pages)
			}
			return nil
		}},
		{"delete removes a key and is safe to repeat", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("gone")
			if _, err := store.Write(ctx, k, []byte("x"), storage.IfAbsent()); err != nil {
				return err
			}
			for i := 0; i < 2; i++ {
				if err := store.Delete(ctx, k); err != nil {
					return fmt.Errorf("delete %d: %v", i, err)
				}
			}
			if _, err := store.Read(ctx, k); !errors.Is(err, storage.ErrNotFound) {
				return fmt.Errorf("read after delete: err = %v, want ErrNotFound", err)
			}
			if _, err := store.Write(ctx, k, []byte("again"), storage.IfAbsent()); err != nil {
				return fmt.Errorf("create-only write after delete: %v", err)
			}
			return nil
		}},
		{"an empty object round-trips", func(ctx context.Context, store storage.Store, prefix string) error {
			key := func(name string) string { return prefix + name }
			k := key("empty")
			if _, err := store.Write(ctx, k, nil, storage.IfAbsent()); err != nil {
				return err
			}
			obj, err := store.Read(ctx, k)
			if err != nil || len(obj.Data) != 0 {
				return fmt.Errorf("read = %q, %v", obj.Data, err)
			}
			return nil
		}},
		{"describe names the adapter and its lock", func(ctx context.Context, store storage.Store, _ string) error {
			d, err := store.Describe(ctx)
			if err != nil {
				return err
			}
			if d.Adapter == "" || d.Container == "" {
				return fmt.Errorf("describe = %+v, want an adapter and a container", d)
			}
			switch d.Lock.Kind {
			case "none", "prefix", "container":
			default:
				return fmt.Errorf("lock kind = %q", d.Lock.Kind)
			}
			return nil
		}},
	}
}
