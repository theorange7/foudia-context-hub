package notebook

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

type fixture struct {
	t     *testing.T
	store *memory.Store
	space *Space
	clock time.Time
	n     int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, store: memory.New("home"), clock: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)}
	sp, err := Open(context.Background(), "home", f.store, nil, func() time.Time { return f.clock })
	if err != nil {
		t.Fatal(err)
	}
	f.space = sp
	if _, err := sp.CreateProject(context.Background(), f.op("writer"), "garden", "Garden", "The vegetable beds"); err != nil {
		t.Fatal(err)
	}
	return f
}

// op returns a fresh operation by the alias. The alias "curator" acts as
// the curator.
func (f *fixture) op(alias string) Op {
	f.n++
	f.clock = f.clock.Add(time.Second)
	return Op{
		WriteID: "write-" + strings.Repeat("0", 4) + string(rune('a'+f.n%26)) + time.Duration(f.n).String(),
		Actor:   Actor{CredentialID: "cred-" + alias, Alias: alias},
		Tool:    "test",
		Curator: alias == "curator",
	}
}

func TestCleanConfinesPaths(t *testing.T) {
	tests := []struct {
		path string
		ok   bool
	}{
		{"projects/garden/brief.md", true},
		{"inbox/a-note.md", true},
		{"", false},
		{"/etc/passwd.md", false},
		{"../other/a.md", false},
		{"projects/../../a.md", false},
		{"projects/./a.md", false},
		{"projects//a.md", false},
		{"projects\\a.md", false},
		{"projects/a.txt", false},
		{"projects/caf\u00e9.md", false},
		{"projects/a b.md", false},
		{".hidden/a.md", false},
		{"projects/a..md", false},
	}
	for _, tt := range tests {
		_, err := Clean(tt.path)
		if (err == nil) != tt.ok {
			t.Errorf("Clean(%q): err = %v, want ok = %v", tt.path, err, tt.ok)
		}
	}
}

func TestKindByPath(t *testing.T) {
	tests := map[string]Kind{
		"projects/index.md":                Registry,
		"projects/garden/brief.md":         Curated,
		"projects/garden/notes/a.md":       Entry,
		"projects/garden/decisions/a.md":   Entry,
		"projects/garden/sessions/a.md":    Entry,
		"projects/garden/claims/a.md":      Entry,
		"inbox/a.md":                       Entry,
		"trash/projects/garden/plan.md":    Trash,
		"projects/garden/plan.md":          Shared,
		"projects/garden/pages/layout.md":  Shared,
		"reference/glossary.md":            Shared,
		"projects/garden/notes.md":         Shared,
		"projects/garden/briefing/note.md": Shared,
	}
	for path, want := range tests {
		if got := KindOf(path); got != want {
			t.Errorf("KindOf(%q) = %q, want %q", path, got, want)
		}
	}
}

// Rule 1: an entry is created once and never edited.
func TestEntryIsCreatedOnceAndNeverEdited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	res, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "note", Title: "Soil test", Text: "pH 6.5"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Path, "projects/garden/notes/") || !strings.HasSuffix(res.Path, "-soil-test.md") {
		t.Errorf("entry path = %q", res.Path)
	}
	doc, err := f.space.Read(ctx, res.Path)
	if err != nil || doc.Text != "pH 6.5" || doc.Stamp.Kind != Entry || doc.Stamp.CreatedBy != "writer" {
		t.Fatalf("read = %+v, %v", doc, err)
	}

	tests := []struct {
		name string
		do   func() error
	}{
		{"a writer cannot edit it as a page", func() error {
			_, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: res.Path, Text: "changed", Base: doc.Fingerprint})
			return err
		}},
		{"a writer cannot delete it", func() error {
			_, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: res.Path, Base: doc.Fingerprint, Delete: true})
			return err
		}},
		{"the curator cannot edit it as a page", func() error {
			_, err := f.space.EditPage(ctx, f.op("curator"), PageRequest{Path: res.Path, Text: "changed", Base: doc.Fingerprint})
			return err
		}},
		{"the curator cannot curate it", func() error {
			_, err := f.space.CuratePage(ctx, f.op("curator"), PageRequest{Path: res.Path, Text: "changed"})
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.do(); !errors.Is(err, ErrRule) {
				t.Errorf("err = %v, want ErrRule", err)
			}
		})
	}
	if again, _ := f.space.Read(ctx, res.Path); again.Text != "pH 6.5" {
		t.Errorf("the entry changed to %q", again.Text)
	}
}

func TestEntryWithNoProjectLandsInTheInbox(t *testing.T) {
	f := newFixture(t)
	res, err := f.space.AddEntry(context.Background(), f.op("writer"), EntryRequest{Type: "note", Text: "loose thought"})
	if err != nil || !strings.HasPrefix(res.Path, "inbox/") {
		t.Fatalf("AddEntry = %+v, %v", res, err)
	}
	if _, err := f.space.AddEntry(context.Background(), f.op("writer"), EntryRequest{Project: "nope", Type: "note", Text: "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an entry for a missing project: err = %v, want ErrNotFound", err)
	}
}

// Rule 2: a curated page is edited by the curator only.
func TestCuratedPageRule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	brief := "projects/garden/brief.md"
	cur, err := f.space.Read(ctx, brief)
	if err != nil || cur.Stamp.Kind != Curated {
		t.Fatalf("brief = %+v, %v", cur, err)
	}
	if _, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: brief, Text: "mine now", Base: cur.Fingerprint}); !errors.Is(err, ErrRule) {
		t.Errorf("a writer editing the brief: err = %v, want ErrRule", err)
	}
	res, err := f.space.CuratePage(ctx, f.op("curator"), PageRequest{Path: brief, Text: "# Garden\n\nNew brief\n", Base: cur.Fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	var stale *StaleError
	if _, err := f.space.CuratePage(ctx, f.op("curator"), PageRequest{Path: brief, Text: "x", Base: cur.Fingerprint}); !errors.As(err, &stale) {
		t.Errorf("a curator edit on an old base: err = %v, want a stale error", err)
	}
	doc, _ := f.space.Read(ctx, brief)
	if doc.Fingerprint != res.Fingerprint || doc.Stamp.EditedBy != "curator" || doc.Stamp.CreatedBy != "writer" {
		t.Errorf("brief after the edit = %+v", doc.Stamp)
	}
}

// Rule 3: a shared page edit names the fingerprint it was based on.
func TestSharedPageRule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	path := "projects/garden/plan.md"
	v1, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "one"})
	if err != nil {
		t.Fatal(err)
	}
	if v1.Fingerprint != Fingerprint("one") {
		t.Errorf("fingerprint = %q, want the SHA-256 of the text", v1.Fingerprint)
	}
	v2, err := f.space.EditPage(ctx, f.op("other"), PageRequest{Path: path, Text: "two", Base: v1.Fingerprint})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		base string
	}{
		{"an edit on the old fingerprint", v1.Fingerprint},
		{"an edit with no fingerprint", ""},
		{"an edit on a made-up fingerprint", "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "three", Base: tt.base})
			var stale *StaleError
			if !errors.As(err, &stale) {
				t.Fatalf("err = %v, want a stale error", err)
			}
			if stale.Current.Text != "two" || stale.Current.Fingerprint != v2.Fingerprint {
				t.Errorf("the rejection carries %q %q, want the current text and fingerprint", stale.Current.Text, stale.Current.Fingerprint)
			}
		})
	}
	if _, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: "projects/garden/new.md", Text: "x", Base: "abc"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an edit of a missing page: err = %v, want ErrNotFound", err)
	}
	doc, _ := f.space.Read(ctx, path)
	if doc.Text != "two" || doc.Stamp.CreatedBy != "writer" || doc.Stamp.EditedBy != "other" {
		t.Errorf("page = %q, stamp %+v", doc.Text, doc.Stamp)
	}
}

// Rule 4: a repeated write ID returns the first result.
func TestRepeatedWriteIDReturnsTheFirstResult(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	op := f.op("writer")
	first, err := f.space.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "note", Text: "once"})
	if err != nil {
		t.Fatal(err)
	}
	before := f.space.Chain().Last()
	second, err := f.space.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "note", Text: "a different text"})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate || second.Path != first.Path || second.Fingerprint != first.Fingerprint {
		t.Errorf("second = %+v, want the first result %+v marked duplicate", second, first)
	}
	if f.space.Chain().Last() != before {
		t.Error("a repeated write ID wrote again")
	}
	// The same ID from another credential is a different write.
	other := op
	other.Actor = Actor{CredentialID: "cred-other", Alias: "other"}
	third, err := f.space.AddEntry(ctx, other, EntryRequest{Project: "garden", Type: "note", Text: "theirs"})
	if err != nil || third.Duplicate {
		t.Errorf("another credential with the same write ID: %+v, %v", third, err)
	}
	if _, err := f.space.AddEntry(ctx, Op{WriteID: "short", Actor: op.Actor}, EntryRequest{Type: "note", Text: "x"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a short write ID: err = %v, want ErrInvalid", err)
	}
}

// Rule 6: a claim has an expiry, and a decision that replaces another marks
// the earlier one superseded and keeps its text.
func TestClaimsAndSupersededDecisions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "claim", Text: "digging bed 2"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a claim with no expiry: err = %v, want ErrInvalid", err)
	}
	soon := f.clock.Add(time.Hour)
	claim, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "claim", Text: "digging bed 2", Expires: &soon})
	if err != nil {
		t.Fatal(err)
	}
	if claims, _, _ := f.space.Claims(ctx, "garden"); len(claims) != 1 || claims[0].Alias != "writer" || claims[0].Subject != "digging bed 2" {
		t.Errorf("claims = %+v", claims)
	}
	f.clock = f.clock.Add(2 * time.Hour)
	if claims, _, _ := f.space.Claims(ctx, "garden"); len(claims) != 0 {
		t.Errorf("an expired claim is still live: %+v", claims)
	}
	_ = claim

	d1, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "decision", Title: "Tomatoes", Text: "Plant tomatoes in bed 1"})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := f.space.AddEntry(ctx, f.op("other"), EntryRequest{Project: "garden", Type: "decision", Title: "Tomatoes", Text: "Bed 3 instead", Supersedes: d1.Path})
	if err != nil {
		t.Fatal(err)
	}
	old, _ := f.space.Read(ctx, d1.Path)
	if old.Text != "Plant tomatoes in bed 1" || old.Stamp.SupersededBy != d2.Path {
		t.Errorf("earlier decision = %q, superseded by %q", old.Text, old.Stamp.SupersededBy)
	}
	if _, err := f.space.AddEntry(ctx, f.op("other"), EntryRequest{Project: "garden", Type: "decision", Text: "again", Supersedes: d1.Path}); !errors.Is(err, ErrInvalid) {
		t.Errorf("superseding twice: err = %v, want ErrInvalid", err)
	}
	if _, err := f.space.AddEntry(ctx, f.op("other"), EntryRequest{Project: "garden", Type: "note", Text: "x", Supersedes: d2.Path}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a note that supersedes: err = %v, want ErrInvalid", err)
	}
}

// Rule 5: a changes-since call lets a returning agent catch up.
func TestChangesSince(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	mark := f.clock
	path := "projects/garden/plan.md"
	v1, _ := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "one"})
	v2, _ := f.space.EditPage(ctx, f.op("other"), PageRequest{Path: path, Text: "two", Base: v1.Fingerprint})
	changes, err := f.space.ChangesSince(ctx, mark)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != path || changes[0].Alias != "other" || changes[0].Fingerprint != v2.Fingerprint {
		t.Errorf("changes = %+v, want the newest change to the page only", changes)
	}
	if later, _ := f.space.ChangesSince(ctx, f.clock); len(later) != 0 {
		t.Errorf("changes since now = %+v", later)
	}
}

func TestArchivedProjectRefusesWriters(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.space.SetProjectState(ctx, f.op("curator"), "garden", Archived); err != nil {
		t.Fatal(err)
	}
	if _, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "note", Text: "x"}); !errors.Is(err, ErrArchived) {
		t.Errorf("a writer adding to an archived project: err = %v, want ErrArchived", err)
	}
	reg, _ := f.space.Read(ctx, RegistryPath)
	if !strings.Contains(reg.Text, "`garden` (archived): Garden. The vegetable beds") {
		t.Errorf("registry = %q", reg.Text)
	}
	if _, err := f.space.CreateProject(ctx, f.op("writer"), "garden", "Again", ""); !errors.Is(err, ErrExists) {
		t.Errorf("creating a project twice: err = %v, want ErrExists", err)
	}
}

func TestDeleteMovesToTrashAndMoveRenames(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	path := "projects/garden/plan.md"
	v1, _ := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "one"})
	res, err := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Base: v1.Fingerprint, Delete: true})
	if err != nil || res.Path != "trash/"+path {
		t.Fatalf("delete = %+v, %v", res, err)
	}
	if _, err := f.space.Read(ctx, path); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deleted page is still there: %v", err)
	}
	if doc, err := f.space.Read(ctx, res.Path); err != nil || doc.Text != "one" || doc.Stamp.Kind != Trash {
		t.Errorf("trash copy = %+v, %v", doc, err)
	}

	a, _ := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: "projects/garden/a.md", Text: "a"})
	moved, err := f.space.Move(ctx, f.op("curator"), a.Path, "projects/garden/pages/b.md")
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := f.space.Read(ctx, moved.Path); err != nil || doc.Text != "a" || doc.Stamp.CreatedBy != "writer" {
		t.Errorf("moved page = %+v, %v", doc, err)
	}
	if _, err := f.space.Read(ctx, a.Path); !errors.Is(err, ErrNotFound) {
		t.Errorf("the old path still exists: %v", err)
	}
}

func TestRestoreIsALoggedWrite(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	path := "projects/garden/plan.md"
	v1, _ := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "one"})
	v2, _ := f.space.EditPage(ctx, f.op("writer"), PageRequest{Path: path, Text: "two", Base: v1.Fingerprint})
	before := f.space.Chain().Last()

	res, err := f.space.Restore(ctx, f.op("curator"), path, v1.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := f.space.Read(ctx, path)
	if doc.Text != "one" || res.Fingerprint != v1.Fingerprint || doc.Stamp.EditedBy != "curator" {
		t.Errorf("after restore: %q, stamp %+v", doc.Text, doc.Stamp)
	}
	rec, err := f.space.Chain().Read(ctx, before+1)
	if err != nil || rec.Event != "write" || rec.Path != path || rec.BaseFP != v2.Fingerprint || rec.NewFP != v1.Fingerprint {
		t.Errorf("restore record = %+v, %v", rec, err)
	}
	history, _ := f.space.History(ctx, path)
	if len(history) != 3 {
		t.Errorf("history has %d states, want 3", len(history))
	}
	if _, err := f.space.Restore(ctx, f.op("curator"), path, Fingerprint("# Garden\n\nThe vegetable beds\n")); !errors.Is(err, ErrNotFound) {
		t.Errorf("restoring a copy this path never held: err = %v, want ErrNotFound", err)
	}
	if n, err := audit.Verify(ctx, f.store); err != nil || n != f.space.Chain().Last() {
		t.Errorf("Verify = %d, %v", n, err)
	}
}

// failingStore fails writes to one key until told to stop.
type failingStore struct {
	storage.Store
	failKey string
}

func (s *failingStore) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if key == s.failKey {
		return "", errors.New("injected failure")
	}
	return s.Store.Write(ctx, key, data, cond)
}

func TestReconcileFinishesAWriteCutShort(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("home")
	failing := &failingStore{Store: mem}
	sp, err := Open(ctx, "home", failing, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	op := func(id string) Op {
		return Op{WriteID: id, Actor: Actor{CredentialID: "c", Alias: "writer"}}
	}
	v1, err := sp.EditPage(ctx, op("write-0001"), PageRequest{Path: "plan.md", Text: "one"})
	if err != nil {
		t.Fatal(err)
	}
	// The file write fails after the audit record landed.
	failing.failKey = "files/plan.md"
	if _, err := sp.EditPage(ctx, op("write-0002"), PageRequest{Path: "plan.md", Text: "two", Base: v1.Fingerprint}); err == nil {
		t.Fatal("the write reported success although the file write failed")
	}
	if doc, _ := sp.Read(ctx, "plan.md"); doc.Text != "one" {
		t.Fatalf("file = %q before reconcile", doc.Text)
	}
	// A restart reconciles the last record against the file it names.
	reopened, err := Open(ctx, "home", mem, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reopened.Read(ctx, "plan.md")
	if err != nil || doc.Text != "two" || doc.Stamp.EditedBy != "writer" {
		t.Errorf("after reconcile: %q, %+v, %v", doc.Text, doc.Stamp, err)
	}
}
