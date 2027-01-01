package notebook

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Access to add an entry is checked on EntryDir, so every entry must land
// there.
func TestEntriesLandInEntryDir(t *testing.T) {
	f := newFixture(t)
	expires := f.clock.Add(time.Hour)
	for typ := range entryFolder {
		for _, project := range []string{"", "garden"} {
			dir, ok := EntryDir(project, typ)
			if !ok {
				t.Fatalf("EntryDir does not know the type %q", typ)
			}
			res, err := f.space.AddEntry(context.Background(), f.op("writer"), EntryRequest{Project: project, Type: typ, Text: "x", Expires: &expires})
			if err != nil {
				t.Fatal(err)
			}
			if name, found := strings.CutPrefix(res.Path, dir); !found || strings.Contains(name, "/") {
				t.Errorf("a %s in project %q landed at %s, want it in %s", typ, project, res.Path, dir)
			}
		}
	}
	if _, ok := EntryDir("garden", "musing"); ok {
		t.Error("EntryDir knows a type that does not exist")
	}
}

func TestOrigin(t *testing.T) {
	for path, want := range map[string]string{
		"projects/garden/a.md":             "projects/garden/a.md",
		"trash/projects/garden/a.md":       "projects/garden/a.md",
		"trash/trash/projects/garden/a.md": "projects/garden/a.md",
		"projects/garden/trash/a.md":       "projects/garden/trash/a.md",
	} {
		if got := Origin(path); got != want {
			t.Errorf("Origin(%q) = %q, want %q", path, got, want)
		}
	}
}
