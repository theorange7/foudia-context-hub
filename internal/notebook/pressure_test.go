package notebook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// deaf is a store that takes a write under the prefix and loses the answer.
type deaf struct {
	storage.Store
	prefix string
}

func (s *deaf) lose(key string) error {
	if s.prefix != "" && strings.HasPrefix(key, s.prefix) {
		return errors.New("connection reset")
	}
	return nil
}

func (s *deaf) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	v, err := s.Store.Write(ctx, key, data, cond)
	return v, errors.Join(err, s.lose(key))
}

func (s *deaf) Delete(ctx context.Context, key string) error {
	return errors.Join(s.Store.Delete(ctx, key), s.lose(key))
}

// Until the next write settles what happened, the index may show a claim too
// many. It must not lack one.
func TestNoLiveClaimIsMissingWhenAnAnswerIsLost(t *testing.T) {
	ctx := context.Background()
	hour := time.Now().UTC().Round(0).Add(time.Hour)
	for name, do := range map[string]func(sp *Space, first string) error{
		"add": func(sp *Space, _ string) error {
			_, err := sp.AddEntry(ctx, slowOp("second"), EntryRequest{Project: "garden", Type: "claim", Text: "y", Expires: &hour})
			return err
		},
		"replace": func(sp *Space, first string) error {
			_, err := sp.AddEntry(ctx, slowOp("second"), EntryRequest{Project: "garden", Type: "claim", Text: "y", Expires: &hour, Supersedes: first})
			return err
		},
		"move": func(sp *Space, first string) error {
			_, err := sp.Move(ctx, slowOp("second"), first, "projects/garden/claims/moved.md")
			return err
		},
		"trash": func(sp *Space, first string) error {
			_, err := sp.EditPage(ctx, slowOp("second"), PageRequest{Path: first, Base: Fingerprint("x"), Delete: true})
			return err
		},
		"restore": func(sp *Space, first string) error {
			_, err := sp.Restore(ctx, slowOp("second"), first, Fingerprint("x"))
			return err
		},
	} {
		// The last two lose the answers about the first claim alone.
		for _, prefix := range []string{"meta/", "files/", "meta/FIRST", "files/FIRST"} {
			t.Run(name+" "+prefix, func(t *testing.T) {
				store := &deaf{Store: memory.New("home")}
				sp, err := Open(ctx, "home", store, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := sp.CreateProject(ctx, slowOp("project"), "garden", "Garden", ""); err != nil {
					t.Fatal(err)
				}
				first, err := sp.AddEntry(ctx, slowOp("first"), EntryRequest{Project: "garden", Type: "claim", Text: "x", Expires: &hour})
				if err != nil {
					t.Fatal(err)
				}
				store.prefix = strings.Replace(prefix, "FIRST", first.Path, 1)
				err = do(sp, first.Path)
				store.prefix = ""
				if prefix == "meta/" && err == nil {
					t.Error("the write succeeded although an answer was lost")
				}
				shown := map[string]bool{}
				claims, _, err := sp.Claims(ctx, "garden")
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range claims {
					shown[c.Path] = true
				}
				paths, _, err := sp.List(ctx, "projects/garden/claims/", "", 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range paths {
					if st, _, _ := sp.stamp(ctx, p); st.Expires != nil && st.SupersededBy == "" && !shown[p] {
						t.Errorf("%s is live and not shown", p)
					}
				}
				if _, err := sp.EditPage(ctx, slowOp("page"), PageRequest{Path: "plan.md", Text: "one"}); err != nil {
					t.Fatal(err)
				}
				sameClaims(t, "after the next write", store, sp, "garden")
			})
		}
	}
}

func TestAProjectIsCreatedAmongManyOnASlowStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &tally{Store: memory.New("home")}
		sp := store.open(t)
		lines := "- `garden` (active): Garden. \n"
		for i := range 2000 {
			p := Project{Slug: fmt.Sprintf("p-%04d", i), Name: "P", State: Active}
			data, _ := json.Marshal(p)
			if _, err := store.Write(t.Context(), projectKey(p.Slug), data, storage.Always()); err != nil {
				t.Fatal(err)
			}
			lines += fmt.Sprintf("- `%s` (active): P. \n", p.Slug)
		}
		want := "# Projects\n\n" + lines + "- `shed` (active): Shed. Tools\n"
		store.delay = 50 * time.Millisecond
		start := time.Now()
		if _, err := sp.CreateProject(t.Context(), slowOp("shed"), "shed", "Shed", "Tools"); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 15*time.Second {
			t.Errorf("the write held the space for %v", took)
		}
		if doc, err := sp.Read(t.Context(), RegistryPath); err != nil || doc.Text != want {
			t.Errorf("the registry has %d bytes, %v, want %d", len(doc.Text), err, len(want))
		}
		store.bad = projectKey("p-0100")
		if _, err := sp.Projects(t.Context()); err == nil {
			t.Error("a project that could not be read went unsaid")
		}
	})
}
