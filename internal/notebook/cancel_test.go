package notebook

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// slowStore wraps a store that can be slow in every way the hub must live
// with. It refuses a call whose context has ended, as a network store does.
type slowStore struct {
	storage.Store
	mu sync.Mutex
	// before runs ahead of each call, one at a time.
	before func(write bool, key string)
	// While abandon is set, a write to an audit key returns an error, and
	// land carries it out later.
	abandon bool
	held    []func() error
	// While hang is set, every call waits for its context to end.
	hang bool
}

func (s *slowStore) enter(ctx context.Context, write bool, key string) error {
	s.mu.Lock()
	if s.before != nil {
		s.before(write, key)
	}
	hang := s.hang
	s.mu.Unlock()
	if hang {
		<-ctx.Done()
	}
	return ctx.Err()
}

func (s *slowStore) Read(ctx context.Context, key string) (storage.Object, error) {
	if err := s.enter(ctx, false, key); err != nil {
		return storage.Object{}, err
	}
	return s.Store.Read(ctx, key)
}

func (s *slowStore) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if err := s.enter(ctx, true, key); err != nil {
		return "", err
	}
	if s.abandon && strings.HasPrefix(key, audit.Prefix) {
		s.held = append(s.held, func() error {
			_, err := s.Store.Write(context.Background(), key, data, cond)
			return err
		})
		return "", errors.New("connection reset")
	}
	return s.Store.Write(ctx, key, data, cond)
}

func (s *slowStore) List(ctx context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	if err := s.enter(ctx, false, prefix); err != nil {
		return storage.Page{}, err
	}
	return s.Store.List(ctx, prefix, cursor, limit)
}

func (s *slowStore) Delete(ctx context.Context, key string) error {
	if err := s.enter(ctx, true, key); err != nil {
		return err
	}
	return s.Store.Delete(ctx, key)
}

// land finishes the newest abandoned write and reports whether it took its
// key.
func (s *slowStore) land() bool { return s.held[len(s.held)-1]() == nil }

// dump lists every object in the store with its bytes.
func (s *slowStore) dump(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	page, err := s.Store.List(context.Background(), "", "", 10_000)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range page.Keys {
		obj, err := s.Store.Read(context.Background(), k)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s\n", k, obj.Data)
	}
	return b.String()
}

var slowNow = time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)

var slowExpiry = slowNow.Add(time.Hour)

// slowClaim is where slowSpace's claim lands. The clock and the write ID fix
// its name.
const slowClaim = "projects/garden/claims/20260105-090000-f565de00.md"

// slowSpace opens a space with one project, one page, one decision, one claim
// and one file in trash. The clock stands still, so two spaces that see the same
// writes hold the same bytes.
func slowSpace(t *testing.T) (*slowStore, *Space) {
	t.Helper()
	store := &slowStore{Store: memory.New("home")}
	sp := reopen(t, store)
	ctx := context.Background()
	base := Fingerprint("one")
	for _, do := range []func() (Result, error){
		func() (Result, error) { return sp.CreateProject(ctx, slowOp("setup-1"), "garden", "Garden", "Beds") },
		func() (Result, error) {
			return sp.EditPage(ctx, slowOp("setup-2"), PageRequest{Path: "plan.md", Text: "one"})
		},
		func() (Result, error) {
			return sp.EditPage(ctx, slowOp("setup-3"), PageRequest{Path: "old.md", Text: "one"})
		},
		func() (Result, error) {
			return sp.EditPage(ctx, slowOp("setup-4"), PageRequest{Path: "old.md", Base: base, Delete: true})
		},
		func() (Result, error) {
			return sp.AddEntry(ctx, slowOp("setup-5"), EntryRequest{Project: "garden", Type: "decision", Title: "Beds", Text: "Bed 1"})
		},
		func() (Result, error) {
			return sp.AddEntry(ctx, slowOp("setup-6"), EntryRequest{Project: "garden", Type: "claim", Text: "digging", Expires: &slowExpiry})
		},
	} {
		if _, err := do(); err != nil {
			t.Fatal(err)
		}
	}
	return store, sp
}

func reopen(t *testing.T, store storage.Store) *Space {
	t.Helper()
	sp, err := Open(context.Background(), "home", store, nil, func() time.Time { return slowNow })
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func slowOp(id string) Op {
	return Op{WriteID: "slow-op-" + id, Actor: Actor{CredentialID: "c1", Alias: "writer-one"}, Curator: true}
}

func firstDecision(t *testing.T, sp *Space) string {
	t.Helper()
	paths, _, err := sp.List(context.Background(), "projects/garden/decisions/", "", 10)
	if err != nil || len(paths) == 0 {
		t.Fatalf("decisions = %v, %v", paths, err)
	}
	for _, p := range paths {
		if strings.HasSuffix(p, "-beds.md") {
			return p
		}
	}
	t.Fatal("no first decision")
	return ""
}

type slowWrite struct {
	name string
	do   func(ctx context.Context, sp *Space, op Op, decision string) (Result, error)
}

var slowWrites = []slowWrite{
	{"create a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.EditPage(ctx, op, PageRequest{Path: "new.md", Text: "new"})
	}},
	{"edit a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.EditPage(ctx, op, PageRequest{Path: "plan.md", Text: "two", Base: Fingerprint("one")})
	}},
	{"delete a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.EditPage(ctx, op, PageRequest{Path: "plan.md", Base: Fingerprint("one"), Delete: true})
	}},
	{"purge a file", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.Purge(ctx, op, "trash/old.md")
	}},
	{"move a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.Move(ctx, op, "plan.md", "moved.md")
	}},
	{"restore a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.Restore(ctx, op, "old.md", Fingerprint("one"))
	}},
	{"curate a page", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.CuratePage(ctx, op, PageRequest{Path: "projects/garden/brief.md", Text: "brief"})
	}},
	{"supersede a decision", func(ctx context.Context, sp *Space, op Op, decision string) (Result, error) {
		return sp.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "decision", Title: "Newer", Text: "Bed 2", Supersedes: decision})
	}},
	{"add a claim", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "claim", Text: "planting", Expires: &slowExpiry})
	}},
	{"release a claim", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "claim", Text: "done", Supersedes: slowClaim})
	}},
	{"move a claim", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.Move(ctx, op, slowClaim, "projects/garden/claims/moved.md")
	}},
	{"delete a claim", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.EditPage(ctx, op, PageRequest{Path: slowClaim, Base: Fingerprint("digging"), Delete: true})
	}},
	{"create a project", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.CreateProject(ctx, op, "shed", "Shed", "Tools")
	}},
	{"archive a project", func(ctx context.Context, sp *Space, op Op, _ string) (Result, error) {
		return sp.SetProjectState(ctx, op, "garden", Archived)
	}},
}

// A caller that cancels at any point either stops a write before it leaves a
// mark, or gets the whole write. There is nothing between the two.
func TestACancelledWriteIsWholeOrAbsent(t *testing.T) {
	for _, w := range slowWrites {
		t.Run(w.name, func(t *testing.T) {
			control, sp := slowSpace(t)
			calls := 0
			control.before = func(bool, string) { calls++ }
			want, err := w.do(context.Background(), sp, slowOp("the-write"), firstDecision(t, sp))
			if err != nil {
				t.Fatal(err)
			}
			whole := control.dump(t)

			stopped, finished := 0, 0
			for at := 1; at <= calls; at++ {
				store, sp := slowSpace(t)
				decision := firstDecision(t, sp)
				ctx, cancel := context.WithCancel(context.Background())
				n, inAudit := 0, false
				store.before = func(write bool, key string) {
					if n++; n == at {
						inAudit = write && strings.HasPrefix(key, audit.Prefix)
						cancel()
					}
				}
				last := sp.Chain().Last()
				_, err := w.do(ctx, sp, slowOp("the-write"), decision)
				cancel()
				store.before = nil
				if err != nil {
					stopped++
					if inAudit {
						t.Errorf("cancel at call %d, while a record was saved, stopped the write: %v", at, err)
					}
					if !errors.Is(err, context.Canceled) {
						t.Errorf("cancel at call %d: err = %v, want context.Canceled", at, err)
					}
					if sp.Chain().Last() != last {
						t.Errorf("cancel at call %d: the write failed and left a record", at)
					}
				} else {
					finished++
					if store.dump(t) != whole {
						t.Errorf("cancel at call %d: the write succeeded and is not whole", at)
					}
				}
				again, rerr := w.do(context.Background(), sp, slowOp("the-write"), decision)
				if rerr != nil {
					t.Fatalf("cancel at call %d: retry: %v", at, rerr)
				}
				if again.Duplicate != (err == nil) || again.Path != want.Path || again.Fingerprint != want.Fingerprint {
					t.Errorf("cancel at call %d: retry = %+v, want %+v, duplicate %v", at, again, want, err == nil)
				}
				if store.dump(t) != whole {
					t.Errorf("cancel at call %d: the space differs after the retry", at)
				}
				sameClaims(t, fmt.Sprintf("cancel at call %d", at), store, sp, "garden")
			}
			if stopped == 0 || finished == 0 {
				t.Errorf("%d writes stopped and %d finished, want some of both", stopped, finished)
			}
		})
	}
}

func TestAWriteCancelledBeforeItStartsReachesNoStore(t *testing.T) {
	store, sp := slowSpace(t)
	decision := firstDecision(t, sp)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store.before = func(write bool, key string) {
		if write {
			t.Errorf("a cancelled write touched %s", key)
		}
	}
	for _, w := range slowWrites {
		if _, err := w.do(ctx, sp, slowOp("the-write"), decision); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want context.Canceled", w.name, err)
		}
	}
}

// matches checks each file and stamp against the newest record about it.
func matches(t *testing.T, store *slowStore, sp *Space) {
	t.Helper()
	ctx := context.Background()
	if _, err := audit.Verify(ctx, store.Store); err != nil {
		t.Fatalf("verify: %v", err)
	}
	changes, err := sp.ChangesSince(ctx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range changes {
		doc, err := sp.Read(ctx, c.Path)
		if c.Event == "remove" {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: err = %v, want it gone, as the chain says", c.Path, err)
			}
			continue
		}
		if err != nil || doc.Fingerprint != c.Fingerprint {
			t.Errorf("%s = %q, %v, want the text the chain names", c.Path, doc.Text, err)
		}
		st, _, err := sp.stamp(ctx, c.Path)
		if err != nil || st.Fingerprint != c.Fingerprint || st.EditedBy != c.Alias {
			t.Errorf("stamp of %s = %+v, %v", c.Path, st, err)
		}
	}
	err = sp.Chain().Writes(ctx, 0, func(r audit.Record) bool {
		if r.Event == "supersede" {
			doc, err := sp.Read(ctx, r.Path)
			if err != nil || doc.Stamp.SupersededBy == "" {
				t.Errorf("%s: stamp = %+v, %v, want it superseded, as the chain says", r.Path, doc.Stamp, err)
			}
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The store loses the answer to one record of a write, says that the record
// is not there, and may finish it later. Whatever it does, the space goes on
// and its files match its chain.
func TestAWriteWhoseRecordLandsLate(t *testing.T) {
	ctx := context.Background()
	page := func(sp *Space, id string) error {
		_, err := sp.EditPage(ctx, slowOp(id), PageRequest{Path: id + ".md", Text: "later"})
		return err
	}
	refusal := func(sp *Space) error {
		_, err := sp.Chain().Append(ctx, audit.Record{Time: slowNow, Tool: "edit_page", Outcome: "error"})
		return err
	}
	tests := []struct {
		name string
		// then runs after the failed write and lands its record.
		then func(t *testing.T, store *slowStore, sp *Space) *Space
		// lands says whether the record can still take its key.
		lands bool
	}{
		{"before the next write", func(t *testing.T, store *slowStore, sp *Space) *Space {
			store.land()
			return sp
		}, true},
		{"before the failed call is recorded", func(t *testing.T, store *slowStore, sp *Space) *Space {
			store.land()
			if err := refusal(sp); err != nil {
				t.Errorf("record the failed call: %v", err)
			}
			return sp
		}, true},
		{"while the next write is under way", func(t *testing.T, store *slowStore, sp *Space) *Space {
			store.before = func(write bool, key string) {
				if write {
					store.before = nil
					store.land()
				}
			}
			return sp
		}, true},
		{"before a restart", func(t *testing.T, store *slowStore, sp *Space) *Space {
			store.land()
			return reopen(t, store)
		}, true},
		{"after the failed call is recorded", func(t *testing.T, store *slowStore, sp *Space) *Space {
			if err := refusal(sp); err != nil {
				t.Errorf("record the failed call: %v", err)
			}
			if store.land() {
				t.Error("the record landed over a newer one")
			}
			return sp
		}, false},
		{"after the next write", func(t *testing.T, store *slowStore, sp *Space) *Space {
			if err := page(sp, "in-between"); err != nil {
				t.Errorf("write: %v", err)
			}
			if store.land() {
				t.Error("the record landed over a newer one")
			}
			return sp
		}, false},
	}
	for _, w := range slowWrites {
		_, control := slowSpace(t)
		records := control.Chain().Last()
		if _, err := w.do(ctx, control, slowOp("the-write"), firstDecision(t, control)); err != nil {
			t.Fatal(err)
		}
		records = control.Chain().Last() - records
		// A write saves one record or two. Lose each in turn.
		for lose := 1; lose <= int(records); lose++ {
			for _, tt := range tests {
				t.Run(fmt.Sprintf("%s/record %d/%s", w.name, lose, tt.name), func(t *testing.T) {
					store, sp := slowSpace(t)
					// Every try at the record is lost, and not the first alone.
					n, record := 0, ""
					store.before = func(write bool, key string) {
						if write && strings.HasPrefix(key, audit.Prefix) && key != record {
							n, record = n+1, key
							store.abandon = n == lose
						}
					}
					_, err := w.do(ctx, sp, slowOp("the-write"), firstDecision(t, sp))
					store.before, store.abandon = nil, false
					if err == nil {
						t.Fatal("the write succeeded although its record is not in the store")
					}
					last := sp.Chain().Last()
					sp = tt.then(t, store, sp)
					for _, id := range []string{"next", "after"} {
						if err := page(sp, id); err != nil {
							t.Fatalf("write %s: %v", id, err)
						}
					}
					rec, err := sp.Chain().Read(ctx, last+1)
					if err != nil {
						t.Fatal(err)
					}
					if landed := rec.Alias == "writer-one" && !strings.HasPrefix(rec.Path, "next") && !strings.HasPrefix(rec.Path, "in-b"); landed != tt.lands {
						t.Errorf("record %d = %+v, want the late record there: %v", last+1, rec, tt.lands)
					}
					matches(t, store, sp)
					sameClaims(t, "after the late record", store, sp, "garden")
					matches(t, store, reopen(t, store))
				})
			}
		}
	}
}

func TestAStoreThatHangsDoesNotHoldTheSpace(t *testing.T) {
	for _, from := range []string{"writes/", audit.Prefix, "files/", "meta/"} {
		t.Run(from, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store, sp := slowSpace(t)
				store.before = func(write bool, key string) {
					store.hang = store.hang || strings.HasPrefix(key, from) && (write || from == "writes/")
				}
				edit := PageRequest{Path: "plan.md", Text: "two", Base: Fingerprint("one")}
				for range 2 {
					start := time.Now()
					if _, err := sp.EditPage(context.Background(), slowOp("the-write"), edit); err == nil {
						t.Fatal("the write succeeded on a store that hangs")
					}
					if took := time.Since(start); took > 2*time.Minute {
						t.Errorf("the write held the space for %v", took)
					}
				}
				store.hang, store.before = false, nil
				if _, err := sp.EditPage(context.Background(), slowOp("the-next"), PageRequest{Path: "next.md", Text: "x"}); err != nil {
					t.Fatalf("a write after the store came back: %v", err)
				}
				matches(t, store, sp)
			})
		})
	}
}
