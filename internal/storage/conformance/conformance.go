// Package conformance is the one test suite every storage adapter must
// pass. An adapter is verified once the suite passes against the live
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

// Run checks store against the contract. It writes only under a fresh
// random prefix and deletes what it wrote, so it is safe on a shared
// container that has no write-once lock.
func Run(t *testing.T, store storage.Store) {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	prefix := "conformance/" + hex.EncodeToString(b) + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cursor := ""
		for {
			page, err := store.List(ctx, prefix, cursor, 1000)
			if err != nil {
				return
			}
			for _, k := range page.Keys {
				_ = store.Delete(ctx, k)
			}
			if page.Next == "" {
				return
			}
			cursor = page.Next
		}
	})
	key := func(name string) string { return prefix + name }

	t.Run("a read right after a write returns that write", func(t *testing.T) {
		k := key("raw")
		for i := 0; i < 5; i++ {
			want := []byte(fmt.Sprintf("version %d", i))
			v, err := store.Write(ctx, k, want, storage.Always())
			if err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
			obj, err := store.Read(ctx, k)
			if err != nil {
				t.Fatalf("read %d: %v", i, err)
			}
			if !bytes.Equal(obj.Data, want) {
				t.Fatalf("read %d returned %q, want %q", i, obj.Data, want)
			}
			if v == "" || obj.Version != v {
				t.Fatalf("read %d version token = %q, the write returned %q", i, obj.Version, v)
			}
		}
	})

	t.Run("reading a missing key reports not found", func(t *testing.T) {
		if _, err := store.Read(ctx, key("missing")); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	})

	t.Run("a create-only write lands once", func(t *testing.T) {
		k := key("once")
		if _, err := store.Write(ctx, k, []byte("first"), storage.IfAbsent()); err != nil {
			t.Fatalf("first write: %v", err)
		}
		if _, err := store.Write(ctx, k, []byte("second"), storage.IfAbsent()); !errors.Is(err, storage.ErrPrecondition) {
			t.Fatalf("second write: err = %v, want ErrPrecondition", err)
		}
		obj, err := store.Read(ctx, k)
		if err != nil || string(obj.Data) != "first" {
			t.Fatalf("read = %q, %v, want the first write", obj.Data, err)
		}
	})

	t.Run("of many racing create-only writes exactly one wins", func(t *testing.T) {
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
				t.Fatalf("writers %d and %d both won", won, i)
			case err == nil:
				won = i
			case !errors.Is(err, storage.ErrPrecondition):
				t.Fatalf("writer %d: err = %v, want ErrPrecondition", i, err)
			}
		}
		if won < 0 {
			t.Fatal("no writer won")
		}
		obj, err := store.Read(ctx, k)
		if want := fmt.Sprintf("writer %d", won); err != nil || string(obj.Data) != want {
			t.Fatalf("read = %q, %v, want %q", obj.Data, err, want)
		}
	})

	t.Run("a write on a version token lands only while the token is current", func(t *testing.T) {
		k := key("cas")
		v1, err := store.Write(ctx, k, []byte("one"), storage.IfAbsent())
		if err != nil {
			t.Fatal(err)
		}
		v2, err := store.Write(ctx, k, []byte("two"), storage.IfVersion(v1))
		if err != nil {
			t.Fatalf("write on the current token: %v", err)
		}
		if v2 == v1 {
			t.Fatalf("the token did not change after a write: %q", v2)
		}
		if _, err := store.Write(ctx, k, []byte("stale"), storage.IfVersion(v1)); !errors.Is(err, storage.ErrPrecondition) {
			t.Fatalf("write on a stale token: err = %v, want ErrPrecondition", err)
		}
		if _, err := store.Write(ctx, key("cas-missing"), []byte("x"), storage.IfVersion(v1)); !errors.Is(err, storage.ErrPrecondition) {
			t.Fatalf("write on a token for a missing key: err = %v, want ErrPrecondition", err)
		}
		obj, err := store.Read(ctx, k)
		if err != nil || string(obj.Data) != "two" || obj.Version != v2 {
			t.Fatalf("read = %q, %q, %v", obj.Data, obj.Version, err)
		}
	})

	t.Run("list returns a prefix in key order, in pages", func(t *testing.T) {
		names := []string{"list/b", "list/a/2", "list/a/1", "list/c", "list/a/10", "list/Z", "list/0", "listing"}
		var want []string
		for _, n := range names {
			if _, err := store.Write(ctx, key(n), []byte(n), storage.IfAbsent()); err != nil {
				t.Fatal(err)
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
				t.Fatal(err)
			}
			if len(page.Keys) > 3 {
				t.Fatalf("a page holds %d keys, over the limit of 3", len(page.Keys))
			}
			got = append(got, page.Keys...)
			pages++
			if page.Next == "" {
				break
			}
			if pages > len(names) {
				t.Fatal("list does not end")
			}
			cursor = page.Next
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("list =\n%v\nwant\n%v", got, want)
		}
		if pages < 3 {
			t.Fatalf("list used %d pages for 7 keys at 3 a page", pages)
		}
	})

	t.Run("delete removes a key and is safe to repeat", func(t *testing.T) {
		k := key("gone")
		if _, err := store.Write(ctx, k, []byte("x"), storage.IfAbsent()); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := store.Delete(ctx, k); err != nil {
				t.Fatalf("delete %d: %v", i, err)
			}
		}
		if _, err := store.Read(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("read after delete: err = %v, want ErrNotFound", err)
		}
		if _, err := store.Write(ctx, k, []byte("again"), storage.IfAbsent()); err != nil {
			t.Fatalf("create-only write after delete: %v", err)
		}
	})

	t.Run("an empty object round-trips", func(t *testing.T) {
		k := key("empty")
		if _, err := store.Write(ctx, k, nil, storage.IfAbsent()); err != nil {
			t.Fatal(err)
		}
		obj, err := store.Read(ctx, k)
		if err != nil || len(obj.Data) != 0 {
			t.Fatalf("read = %q, %v", obj.Data, err)
		}
	})

	t.Run("describe names the adapter and its lock", func(t *testing.T) {
		d, err := store.Describe(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if d.Adapter == "" || d.Container == "" {
			t.Fatalf("describe = %+v, want an adapter and a container", d)
		}
		switch d.Lock.Kind {
		case "none", "prefix", "container":
		default:
			t.Fatalf("lock kind = %q", d.Lock.Kind)
		}
	})
}
