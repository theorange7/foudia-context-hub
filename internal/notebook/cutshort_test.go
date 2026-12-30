package notebook

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// failing is a store that stops working at the nth change to it. With lands,
// the nth change is stored and only its answer is lost.
type failing struct {
	storage.Store
	at, n int
	lands bool
}

func (f *failing) next() (fail, land bool) {
	if f.at == 0 {
		return false, true
	}
	f.n++
	return f.n >= f.at, f.n < f.at || f.n == f.at && f.lands
}

func (f *failing) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	fail, land := f.next()
	var v storage.VersionToken
	var err error
	if land {
		v, err = f.Store.Write(ctx, key, data, cond)
	}
	if fail && err == nil {
		return "", errors.New("connection reset")
	}
	return v, err
}

func (f *failing) Delete(ctx context.Context, key string) error {
	fail, land := f.next()
	if land {
		if err := f.Store.Delete(ctx, key); err != nil {
			return err
		}
	}
	if fail {
		return errors.New("connection reset")
	}
	return nil
}

// TestARetryAfterAFailureAtAnyPointHappensOnce cuts each kind of write off at
// every change it makes to the store, then sends it again.
func TestARetryAfterAFailureAtAnyPointHappensOnce(t *testing.T) {
	ctx := context.Background()
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	setup := func(id string) Op { o := recoveryOp(id); o.Curator = true; return o }
	must := func(t *testing.T) func(Result, error) Result {
		return func(r Result, err error) Result {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
	}
	// Each case prepares a space and returns the write to interrupt and a
	// check of what must hold once it is done.
	cases := map[string]func(t *testing.T, sp *Space) (do func(*Space) (Result, error), check func(*testing.T, *Space, Result)){
		"claim that supersedes": func(t *testing.T, sp *Space) (func(*Space) (Result, error), func(*testing.T, *Space, Result)) {
			old := must(t)(sp.AddEntry(ctx, setup("old"), EntryRequest{Project: "garden", Type: "claim", Text: "old", Expires: &expires}))
			return func(sp *Space) (Result, error) {
					return sp.AddEntry(ctx, setup("target"), EntryRequest{Project: "garden", Type: "claim", Title: "Beds", Text: "new", Supersedes: old.Path, Expires: &expires})
				}, func(t *testing.T, sp *Space, r Result) {
					doc, err := sp.Read(ctx, r.Path)
					if err != nil || doc.Stamp.Type != "claim" || doc.Stamp.Title != "Beds" || doc.Stamp.Expires == nil {
						t.Errorf("stamp = %+v, %v, want the claim's type, title and expiry", doc.Stamp, err)
					}
					if prev, _ := sp.Read(ctx, old.Path); prev.Stamp.SupersededBy != r.Path {
						t.Errorf("superseded_by = %q, want %q", prev.Stamp.SupersededBy, r.Path)
					}
					if paths, _, _ := sp.List(ctx, "projects/garden/claims/", "", 10); len(paths) != 2 {
						t.Errorf("claims = %v, want two", paths)
					}
				}
		},
		"new project": func(t *testing.T, _ *Space) (func(*Space) (Result, error), func(*testing.T, *Space, Result)) {
			return func(sp *Space) (Result, error) { return sp.CreateProject(ctx, setup("target"), "tax", "Tax", "2030") },
				func(t *testing.T, sp *Space, r Result) {
					if _, err := sp.Project(ctx, "tax"); err != nil {
						t.Error(err)
					}
					brief, err := sp.Read(ctx, "projects/tax/brief.md")
					if err != nil || brief.Stamp.Kind != Curated || r.Path != brief.Path {
						t.Errorf("brief = %+v, %v, result %+v", brief.Stamp, err, r)
					}
					reg, _ := sp.Read(ctx, RegistryPath)
					if want := "# Projects\n\n- `garden` (active): Garden. \n- `tax` (active): Tax. 2030\n"; reg.Text != want {
						t.Errorf("registry = %q", reg.Text)
					}
				}
		},
		"project state": func(t *testing.T, _ *Space) (func(*Space) (Result, error), func(*testing.T, *Space, Result)) {
			return func(sp *Space) (Result, error) {
					return sp.SetProjectState(ctx, setup("target"), "garden", Paused)
				}, func(t *testing.T, sp *Space, r Result) {
					p, _ := sp.Project(ctx, "garden")
					reg, _ := sp.Read(ctx, RegistryPath)
					if p.State != Paused || r.Fingerprint != reg.Fingerprint || reg.Text != "# Projects\n\n- `garden` (paused): Garden. \n" {
						t.Errorf("state %q, registry %q", p.State, reg.Text)
					}
				}
		},
		"delete": func(t *testing.T, sp *Space) (func(*Space) (Result, error), func(*testing.T, *Space, Result)) {
			page := must(t)(sp.CuratePage(ctx, setup("page"), PageRequest{Path: "projects/garden/policy.md", Text: "rule"}))
			return func(sp *Space) (Result, error) {
					return sp.EditPage(ctx, setup("target"), PageRequest{Path: page.Path, Base: page.Fingerprint, Delete: true})
				}, func(t *testing.T, sp *Space, r Result) {
					if _, err := sp.Read(ctx, page.Path); !errors.Is(err, ErrNotFound) {
						t.Errorf("the page is still there: %v", err)
					}
					if doc, err := sp.Read(ctx, r.Path); err != nil || doc.Text != "rule" || doc.Stamp.Kind != Trash {
						t.Errorf("trash = %+v, %v", doc, err)
					}
				}
		},
		"move": func(t *testing.T, sp *Space) (func(*Space) (Result, error), func(*testing.T, *Space, Result)) {
			page := must(t)(sp.EditPage(ctx, setup("page"), PageRequest{Path: "plan.md", Text: "plan"}))
			return func(sp *Space) (Result, error) { return sp.Move(ctx, setup("target"), page.Path, "kept/plan.md") },
				func(t *testing.T, sp *Space, r Result) {
					if _, err := sp.Read(ctx, page.Path); !errors.Is(err, ErrNotFound) {
						t.Errorf("the old path is still there: %v", err)
					}
					if doc, err := sp.Read(ctx, "kept/plan.md"); err != nil || doc.Text != "plan" {
						t.Errorf("moved = %+v, %v", doc, err)
					}
				}
		},
	}
	for name, prepare := range cases {
		for _, lands := range []bool{false, true} {
			for _, restart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/lands=%v/restart=%v", name, lands, restart), func(t *testing.T) {
					t.Parallel()
					for at := 1; ; at++ {
						if at > 40 {
							t.Fatal("the write never got through")
						}
						store := &failing{Store: memory.New("home"), lands: lands}
						open := func() *Space {
							sp, err := Open(ctx, "home", store, nil, nil)
							if err != nil {
								t.Fatalf("change %d: open: %v", at, err)
							}
							return sp
						}
						sp := open()
						must(t)(sp.CreateProject(ctx, setup("garden"), "garden", "Garden", ""))
						do, check := prepare(t, sp)

						store.at, store.n = at, 0
						_, first := do(sp)
						store.at = 0
						if restart {
							sp = open()
						}
						writes := countWrites(t, sp)
						r, err := do(sp)
						if err != nil {
							t.Fatalf("change %d: the retry: %v", at, err)
						}
						check(t, sp, r)
						if t.Failed() {
							t.Fatalf("at change %d", at)
						}
						if _, err := audit.Verify(ctx, store); err != nil {
							t.Fatalf("change %d: %v", at, err)
						}
						if first == nil {
							if got := countWrites(t, sp); !r.Duplicate || got != writes {
								t.Fatalf("a repeat of a finished write wrote again")
							}
							return
						}
					}
				})
			}
		}
	}
}

func countWrites(t *testing.T, sp *Space) int {
	t.Helper()
	n := 0
	if err := sp.Chain().Writes(context.Background(), 0, func(audit.Record) bool { n++; return true }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRestoreBringsBackTheRuleAndTheStatus(t *testing.T) {
	ctx := context.Background()
	sp, err := Open(ctx, "home", memory.New("home"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	curator := func(id string) Op { o := recoveryOp(id); o.Curator = true; return o }
	page, err := sp.CuratePage(ctx, curator("page"), PageRequest{Path: "policy.md", Text: "rule"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.EditPage(ctx, curator("delete"), PageRequest{Path: page.Path, Base: page.Fingerprint, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Restore(ctx, curator("restore"), page.Path, page.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.EditPage(ctx, recoveryOp("writer"), PageRequest{Path: page.Path, Text: "mine", Base: page.Fingerprint}); !errors.Is(err, ErrRule) {
		t.Errorf("a writer's edit of a restored curated page: err = %v, want ErrRule", err)
	}

	old, _ := sp.AddEntry(ctx, curator("old"), EntryRequest{Type: "decision", Text: "old"})
	next, err := sp.AddEntry(ctx, curator("new"), EntryRequest{Type: "decision", Text: "new", Supersedes: old.Path})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Move(ctx, curator("move"), old.Path, "inbox/moved.md"); err != nil {
		t.Fatal(err)
	}
	if doc, _ := sp.Read(ctx, "inbox/moved.md"); doc.Stamp.SupersededBy != next.Path {
		t.Errorf("superseded_by after a move = %q, want %q", doc.Stamp.SupersededBy, next.Path)
	}
}

func TestChangesSinceLooksPastARecordWithAnEarlierTime(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	sp, err := Open(ctx, "home", memory.New("home"), nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.EditPage(ctx, recoveryOp("page"), PageRequest{Path: "plan.md", Text: "one"}); err != nil {
		t.Fatal(err)
	}
	// A slow read that began before the write is recorded after it.
	if _, err := sp.Chain().Append(ctx, audit.Record{Time: now.Add(-time.Hour), Tool: "read", Outcome: "ok"}); err != nil {
		t.Fatal(err)
	}
	if got, err := sp.ChangesSince(ctx, now.Add(-time.Minute)); err != nil || len(got) != 1 {
		t.Errorf("changes = %v, %v, want the write", got, err)
	}
}

// A space from before the cap can hold more projects than its registry has
// room for. It takes no new project, and every other write goes on.
func TestASpaceWithTooManyProjectsStillWrites(t *testing.T) {
	ctx := context.Background()
	store := memory.New("home")
	sp, err := Open(ctx, "home", store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	longProjects(t, store, 300)
	if _, err := sp.CreateProject(ctx, recoveryOp("last"), "zz", "Last", ""); !errors.Is(err, ErrLimit) {
		t.Errorf("a new project: err = %v, want ErrLimit", err)
	}
	if _, err := sp.EditPage(ctx, recoveryOp("page"), PageRequest{Path: "plan.md", Text: "one"}); err != nil {
		t.Errorf("a page after the refusal: %v", err)
	}
}

func TestAPageMovedOutOfTrashKeepsItsRule(t *testing.T) {
	ctx := context.Background()
	sp, err := Open(ctx, "home", memory.New("home"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	curator := func(id string) Op { o := recoveryOp(id); o.Curator = true; return o }
	for name, create := range map[string]func(Op, PageRequest) (Result, error){
		"rules": func(o Op, r PageRequest) (Result, error) { return sp.CuratePage(ctx, o, r) },
		"plan":  func(o Op, r PageRequest) (Result, error) { return sp.EditPage(ctx, o, r) },
	} {
		page, err := create(curator(name+"-new"), PageRequest{Path: name + ".md", Text: name})
		if err != nil {
			t.Fatal(err)
		}
		before, err := sp.Read(ctx, page.Path)
		if err != nil {
			t.Fatal(err)
		}
		gone, err := sp.EditPage(ctx, curator(name+"-delete"), PageRequest{Path: page.Path, Base: page.Fingerprint, Delete: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sp.Move(ctx, curator(name+"-move"), gone.Path, page.Path); err != nil {
			t.Fatal(err)
		}
		if doc, err := sp.Read(ctx, page.Path); err != nil || doc.Stamp.Kind != before.Stamp.Kind {
			t.Errorf("%s: kind = %q, %v, want %q as before the delete", name, doc.Stamp.Kind, err, before.Stamp.Kind)
		}
	}
}
