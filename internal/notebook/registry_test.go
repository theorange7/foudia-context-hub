package notebook

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// longProjects stores n projects that each take the most room in the
// registry.
func longProjects(t *testing.T, store storage.Store, n int) {
	t.Helper()
	for i := range n {
		slug := fmt.Sprintf("p%04d-", i)
		p := Project{
			Slug: slug + strings.Repeat("a", maxSlug-len(slug)), State: Active,
			Name: strings.Repeat("n", maxName), Summary: strings.Repeat("s", maxSummary),
		}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Write(t.Context(), projectKey(p.Slug), data, storage.Always()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAFullRegistryRefusesAProjectAndCreatesNothing(t *testing.T) {
	store := &tally{Store: memory.New("home")}
	sp := store.open(t)
	fits := (MaxText - len(registryHead)) / longestLine
	longProjects(t, store, fits-2) // the space has a short one already
	name, summary := strings.Repeat("n", maxName), strings.Repeat("s", maxSummary)
	last, over := "z1-"+strings.Repeat("a", maxSlug-3), "z2-"+strings.Repeat("a", maxSlug-3)

	if _, err := sp.CreateProject(t.Context(), slowOp("last"), last, name, summary); err != nil {
		t.Fatalf("the last project that fits: %v", err)
	}
	before, err := sp.Read(t.Context(), RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := CountProjects(before.Text); n.Total != fits || n.Active != fits || n.Room != 0 {
		t.Errorf("count = %+v, want %d active and no room", n, fits)
	}

	if _, err := sp.CreateProject(t.Context(), slowOp("over"), over, name, summary); !errors.Is(err, ErrLimit) {
		t.Fatalf("a project past the end gives %v, want ErrLimit", err)
	}
	if _, err := sp.Project(t.Context(), over); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refused project is there: %v", err)
	}
	if _, err := sp.Read(t.Context(), "projects/"+over+"/brief.md"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refused project has a brief: %v", err)
	}
	if after, err := sp.Read(t.Context(), RegistryPath); err != nil || after.Fingerprint != before.Fingerprint {
		t.Errorf("the refusal changed the registry: %v", err)
	}
	// A slug that is taken is told so, full or not.
	if _, err := sp.CreateProject(t.Context(), slowOp("again"), last, "N", ""); !errors.Is(err, ErrExists) {
		t.Errorf("a taken slug gives %v, want ErrExists", err)
	}
}

func TestEveryProjectInAFullRegistryCanBeArchived(t *testing.T) {
	var projects []Project
	short := func(i int) Project { return Project{Slug: fmt.Sprintf("p-%05d", i), Name: "P", State: Active} }
	each := registrySize([]Project{short(0)}) - registrySize(nil)
	for i := range (MaxText - registrySize(nil)) / each {
		projects = append(projects, short(i))
	}
	if registrySize(projects) > MaxText || registrySize(append(projects, short(len(projects)))) <= MaxText {
		t.Fatalf("%d projects do not fill the registry", len(projects))
	}
	for i := range projects {
		projects[i].State = Archived
	}
	if size := len(registryText(projects)); size > MaxText {
		t.Errorf("with every project archived the registry has %d bytes, over %d", size, MaxText)
	}

	store := &tally{Store: memory.New("home")}
	sp := store.open(t)
	longProjects(t, store, (MaxText-len(registryHead))/longestLine-1)
	all, err := sp.Projects(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.SetProjectState(t.Context(), slowOp("archive"), all[0].Slug, Archived); err != nil {
		t.Errorf("a full registry takes no change of state: %v", err)
	}
}

func TestCountProjects(t *testing.T) {
	text := registryText([]Project{
		{Slug: "garden", State: Active, Name: "Garden", Summary: "- `decoy` (active): not a project"},
		{Slug: "shed", State: Paused, Name: "Shed"},
		{Slug: "old", State: Archived, Name: "Old"},
		{Slug: "older", State: Archived, Name: "Older\n- `decoy` (paused): x"},
	})
	n := CountProjects(text)
	if n.Total != 4 || n.Active != 1 || n.Paused != 1 || n.Archived != 2 {
		t.Errorf("count = %+v", n)
	}
	if n.Room < 200 || n.Room > 210 {
		t.Errorf("room = %d", n.Room)
	}
	if n := CountProjects(""); n.Total != 0 || n.Room != (MaxText-len(registryHead))/longestLine {
		t.Errorf("a new space counts %+v", n)
	}
}
