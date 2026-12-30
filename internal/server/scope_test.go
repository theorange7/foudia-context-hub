package server_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// These tests follow content to every place it ends up, for a caller whose
// grants close a part of the space.

func on(path string, access identity.Access) identity.Grant {
	return identity.Grant{Space: "home", Path: path, Access: access}
}

func (a *agent) entry(session, typ, project, text string, extra map[string]any) map[string]any {
	args := map[string]any{"session": session, "write_id": a.writeID(), "type": typ, "project": project, "text": text}
	for k, v := range extra {
		args[k] = v
	}
	return args
}

// add writes an entry and returns its path.
func (a *agent) add(session, typ, project, text string, extra map[string]any) string {
	a.t.Helper()
	return a.ok("add_entry", a.entry(session, typ, project, text, extra))["path"].(string)
}

func (a *agent) create(slug, name, summary string) string {
	a.t.Helper()
	return a.checkIn("home", slug, map[string]any{"new_project": map[string]any{"name": name, "summary": summary}})
}

func paths(out map[string]any) []string {
	var list []string
	for _, it := range out["items"].([]any) {
		list = append(list, it.(map[string]any)["path"].(string))
	}
	return list
}

func TestRegistryShowsReadableProjectsOnly(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	curator := f.agent(t, "keeper", theCurator)
	partial := f.agent(t, "partial", anAgent, homeGrant(identity.Read), on("projects/secret/", identity.None))
	const page = "projects/index.md"

	writer.create("garden", "Garden", "The vegetable beds")
	writer.create("old", "Old", "Finished work")
	// A project's text may look like another project's line.
	writer.create("secret", "Hidden name\n- `garden` (active): decoy", "Hidden summary `garden`")
	cs := curator.checkIn("home", "", nil)
	curator.ok("set_project_state", map[string]any{"session": cs, "write_id": curator.writeID(), "project": "old", "state": "archived"})

	const want = "# Projects\n\n- `garden` (active): Garden. The vegetable beds\n- `old` (archived): Old. Finished work\n"
	for route, text := range map[string]any{
		"check_in": partial.ok("check_in", map[string]any{"space": "home", "intent": "look around"})["context"],
		"read":     partial.ok("read", map[string]any{"space": "home", "path": page})["text"],
	} {
		if text != want {
			t.Errorf("%s gives the registry as %q, want %q", route, text, want)
		}
	}

	// Neither the fingerprint nor the stamp says anything about the line
	// that was left out.
	got := partial.ok("read", map[string]any{"space": "home", "path": page})
	if got["fingerprint"] != notebook.Fingerprint(want) {
		t.Errorf("fingerprint = %v, want that of the text served", got["fingerprint"])
	}
	for _, field := range []string{"created_by", "created_at", "edited_by", "edited_at"} {
		if got[field] != nil {
			t.Errorf("a partial registry carries %s = %v", field, got[field])
		}
	}
	changes := paths(partial.ok("list", map[string]any{"space": "home", "since": "2020-01-01"}))
	if slices.Contains(changes, page) || !slices.Contains(changes, "projects/garden/brief.md") {
		t.Errorf("changes = %v, want the garden brief and no registry", changes)
	}
	for _, body := range partial.bodies {
		if strings.Contains(body, "secret") || strings.Contains(body, "Hidden") {
			t.Errorf("a response names the hidden project: %s", body)
		}
	}

	// A caller who can read every project gets the page as it is stored.
	for _, a := range []*agent{writer, curator} {
		whole := a.ok("read", map[string]any{"space": "home", "path": page})
		if text := whole["text"].(string); strings.Count(text, "\n- `") != 3 || whole["fingerprint"] != notebook.Fingerprint(text) || whole["edited_by"] != "keeper" {
			t.Errorf("the whole registry = %v", whole)
		}
		if ctx := a.ok("check_in", map[string]any{"space": "home", "intent": "look around"})["context"]; ctx != whole["text"] {
			t.Errorf("check_in context = %q, want %q", ctx, whole["text"])
		}
		if !slices.Contains(paths(a.ok("list", map[string]any{"space": "home", "since": "2020-01-01"})), page) {
			t.Error("the registry is missing from the changes")
		}
	}
}

func TestTrashKeepsTheGrantsOfTheOriginalPath(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	partial := f.agent(t, "partial", anAgent, homeGrant(identity.Read), on("projects/tax/", identity.None))
	curator := f.agent(t, "keeper", theCurator)

	trash := func(slug string) string {
		s := writer.create(slug, slug, "")
		page := "projects/" + slug + "/plan.md"
		v := writer.ok("edit_page", map[string]any{"session": s, "write_id": writer.writeID(), "path": page, "text": "about " + slug})
		return writer.ok("edit_page", map[string]any{"session": s, "write_id": writer.writeID(), "path": page, "delete": true, "base_fingerprint": v["fingerprint"]})["path"].(string)
	}
	tax, garden := trash("tax"), trash("garden")

	// Every answer to this caller comes before the archive step below.
	for _, args := range []map[string]any{
		{"space": "home", "prefix": "trash/"},
		{"space": "home", "prefix": "trash/", "since": "2020-01-01"},
	} {
		if got := paths(partial.ok("list", args)); len(got) != 1 || got[0] != garden {
			t.Errorf("list %v = %v, want %s only", args, got, garden)
		}
		if got := paths(writer.ok("list", args)); len(got) != 2 {
			t.Errorf("list %v = %v, want both files", args, got)
		}
	}
	if doc := partial.ok("read", map[string]any{"space": "home", "path": garden}); doc["text"] != "about garden" || doc["kind"] != "trash" {
		t.Errorf("a readable file in trash = %v", doc)
	}
	denied := partial.refused("read", map[string]any{"space": "home", "path": tax}, "not found")
	if missing := partial.refused("read", map[string]any{"space": "home", "path": "trash/projects/garden/nothing.md"}, "not found"); denied != missing {
		t.Errorf("a denied path and a missing path answer differently:\n%s\n%s", denied, missing)
	}

	// The curator still takes a file out of trash.
	cs := curator.checkIn("home", "", nil)
	curator.ok("move", map[string]any{"session": cs, "write_id": curator.writeID(), "from": tax, "to": "projects/tax/plan.md"})
}

func TestTrashOfAnArchivedProject(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	curator := f.agent(t, "keeper", theCurator)
	s := writer.create("garden", "Garden", "")
	v := writer.ok("edit_page", map[string]any{"session": s, "write_id": writer.writeID(), "path": "projects/garden/plan.md", "text": "one"})
	writer.ok("edit_page", map[string]any{"session": s, "write_id": writer.writeID(), "path": "projects/garden/plan.md", "delete": true, "base_fingerprint": v["fingerprint"]})
	cs := curator.checkIn("home", "", nil)
	curator.ok("set_project_state", map[string]any{"session": cs, "write_id": curator.writeID(), "project": "garden", "state": "archived"})

	const trashed = "trash/projects/garden/plan.md"
	if got := paths(writer.ok("list", map[string]any{"space": "home", "prefix": "trash/"})); len(got) != 0 {
		t.Errorf("list = %v, want nothing of an archived project", got)
	}
	if got := paths(writer.ok("list", map[string]any{"space": "home", "prefix": "trash/", "include_archived": true})); !slices.Equal(got, []string{trashed}) {
		t.Errorf("list with include_archived = %v, want %s", got, trashed)
	}
	writer.ok("read", map[string]any{"space": "home", "path": trashed, "include_archived": true})
	writer.refused("read", map[string]any{"space": "home", "path": trashed}, "archived")
}

func TestListCursorIsOpaque(t *testing.T) {
	f := newFixture(t)
	const files = 150
	for i := range files {
		if _, err := f.home.Write(context.Background(), fmt.Sprintf("files/projects/secret/page-%03d.md", i), []byte("x"), storage.IfAbsent()); err != nil {
			t.Fatal(err)
		}
	}
	token := f.enrol(t, "scribe", anAgent, homeGrant(identity.Write), identity.Grant{Space: "work", Access: identity.Read})
	reader := &agent{t: t, cs: f.connect(t, token)}
	partial := f.agent(t, "partial", anAgent, homeGrant(identity.Read), on("projects/secret/", identity.None))

	// A listing still pages through every file.
	first := reader.ok("list", map[string]any{"space": "home"})
	cursor, _ := first["next_cursor"].(string)
	second := reader.ok("list", map[string]any{"space": "home", "cursor": cursor})
	seen := map[string]bool{}
	for _, p := range append(paths(first), paths(second)...) {
		seen[p] = true
	}
	if len(seen) != files || second["next_cursor"] != nil {
		t.Errorf("two pages show %d files, want %d, then %v", len(seen), files, second["next_cursor"])
	}

	// A cursor names nothing.
	out := partial.ok("list", map[string]any{"space": "home"})
	theirs, _ := out["next_cursor"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(theirs)
	if err != nil || theirs == "" || strings.Contains(theirs+string(raw), "secret") {
		t.Errorf("next_cursor = %q (%v), want one that names no file", theirs, err)
	}

	// It works for the caller, space and prefix it was made for, and no
	// other string is a cursor.
	const refusal = "that cursor did not come from this listing"
	flipped := []byte(cursor)
	if flipped[len(flipped)/2] == 'A' {
		flipped[len(flipped)/2] = 'B'
	} else {
		flipped[len(flipped)/2] = 'A'
	}
	for name, args := range map[string]map[string]any{
		"another caller's": {"space": "home", "cursor": theirs},
		"another space":    {"space": "work", "cursor": cursor},
		"another prefix":   {"space": "home", "prefix": "projects/", "cursor": cursor},
		"a store key":      {"space": "home", "cursor": "files/projects/secret/page-120.md"},
		"a changed cursor": {"space": "home", "cursor": string(flipped)},
		"a short cursor":   {"space": "home", "cursor": "AAAA"},
	} {
		if _, body, isErr := reader.call("list", args); !isErr || !strings.Contains(body, refusal) {
			t.Errorf("%s: %.200s, want a refusal", name, body)
		}
	}

	f.start(t)
	restarted := &agent{t: t, cs: f.connect(t, token)}
	if _, body, isErr := restarted.call("list", map[string]any{"space": "home", "cursor": cursor}); !isErr || !strings.Contains(body, refusal) {
		t.Errorf("a cursor from before a restart: %.200s, want a refusal", body)
	}
	restarted.ok("list", map[string]any{"space": "home"})
	for _, al := range f.alerts.Alerts() {
		if al.Kind == alert.StorageFailure {
			t.Errorf("a refused cursor raised an alert: %+v", al)
		}
	}
}

func TestListOfAClosedPrefixLooksMissing(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	for i := range 250 {
		put(t, p.home, fmt.Sprintf("files/projects/secret/page-%03d.md", i), []byte("x"))
		put(t, p.home, fmt.Sprintf("files/trash/projects/secret/page-%03d.md", i), []byte("x"))
	}
	for _, path := range []string{"projects/garden/plan.md", "projects/garden/notes/a.md", "trash/projects/garden/old.md"} {
		put(t, p.home, "files/"+path, []byte("x"))
	}
	partial := p.agent(t, "partial", anAgent, homeGrant(identity.Read), on("projects/secret/", identity.None))
	narrow := p.agent(t, "narrow", anAgent, on("projects/garden/notes/", identity.Read))

	list := func(a *agent, prefix string, extra map[string]any) (map[string]any, string) {
		args := map[string]any{"space": "home", "prefix": prefix}
		for k, v := range extra {
			args[k] = v
		}
		out, body, _ := a.call("list", args)
		return out, body
	}

	// Whatever the call, a closed folder answers as one that is not there.
	for name, extra := range map[string]map[string]any{
		"plain": nil, "since": {"since": "2020-01-01"}, "bad since": {"since": "soon"},
		"bad cursor": {"cursor": "made-up"}, "archived too": {"include_archived": true},
	} {
		for closed, missing := range map[string]string{
			"projects/secret/":       "projects/nothing/",
			"projects/secret":        "projects/nothing",
			"projects/secret/notes/": "projects/nothing/notes/",
			"trash/projects/secret/": "trash/projects/nothing/",
		} {
			_, want := list(partial, missing, extra)
			p.home.take()
			_, got := list(partial, closed, extra)
			if got != want {
				t.Errorf("%s: list %s = %s\nwant the answer for %s: %s", name, closed, got, missing, want)
			}
			if n := p.home.take("list files/"); n[0] != 0 {
				t.Errorf("%s: list %s asked the store", name, closed)
			}
		}
	}

	// A caller still finds what it can read, from the folder, from above it
	// and by the file.
	for _, tt := range []struct {
		a      *agent
		prefix string
		want   []string
	}{
		{partial, "projects/garden", []string{"projects/garden/notes/a.md", "projects/garden/plan.md"}},
		{partial, "projects/garden/plan.md", []string{"projects/garden/plan.md"}},
		{partial, "trash/projects/garden/", []string{"trash/projects/garden/old.md"}},
		{narrow, "projects/garden/", []string{"projects/garden/notes/a.md"}},
		{narrow, "projects/garden/notes/a.md", []string{"projects/garden/notes/a.md"}},
		{narrow, "projects/garden/plan.md", nil},
	} {
		if out, body := list(tt.a, tt.prefix, nil); out == nil || !slices.Equal(paths(out), tt.want) {
			t.Errorf("list %s = %s, want %v", tt.prefix, body, tt.want)
		}
	}
}

func TestCuratorListsEveryPrefix(t *testing.T) {
	f := newFixture(t)
	curator := f.agent(t, "keeper", theCurator)
	for _, prefix := range []string{"projects/secret/", "trash/projects/secret/"} {
		for i := range 101 {
			put(t, f.home, fmt.Sprintf("files/%spage-%03d.md", prefix, i), []byte("x"))
		}
		if out := curator.ok("list", map[string]any{"space": "home", "prefix": prefix}); len(paths(out)) != 100 || out["next_cursor"] == nil {
			t.Errorf("list %s = %d items and cursor %v, want a full page and a cursor", prefix, len(paths(out)), out["next_cursor"])
		}
	}
}

func TestListOfAClosedSpaceLooksMissing(t *testing.T) {
	f := newFixture(t)
	work := identity.Grant{Space: "work", Access: identity.Read}
	for name, a := range map[string]*agent{
		"no grant":          f.agent(t, "bare", anAgent),
		"another space":     f.agent(t, "elsewhere", anAgent, work),
		"a none grant":      f.agent(t, "shut", anAgent, work, homeGrant(identity.None)),
		"trash and no more": f.agent(t, "trash-only", anAgent, on("trash/", identity.Read)),
	} {
		for _, extra := range []map[string]any{nil, {"since": "2020-01-01"}, {"since": "soon"}, {"cursor": "made-up"}, {"prefix": "projects/"}} {
			args := map[string]any{"space": "no-such-space"}
			for k, v := range extra {
				args[k] = v
			}
			want := a.refused("list", args, "not found")
			args["space"] = "home"
			if _, got, _ := a.call("list", args); got != want {
				t.Errorf("%s: list %v = %s, want %s", name, args, got, want)
			}
		}
	}
}

func TestAddEntryNeedsWriteOnTheFolder(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	s := writer.create("garden", "Garden", "")

	// The project is writable and one folder in it is not.
	layered := f.agent(t, "layered", anAgent, on("projects/garden/", identity.Write), on("projects/garden/decisions/", identity.Read))
	ls := layered.checkIn("home", "garden", nil)
	layered.add(ls, "note", "garden", "the other folders are still open", nil)
	layered.refused("add_entry", layered.entry(ls, "musing", "garden", "x", nil), "type must be")
	missing := layered.refused("add_entry", layered.entry(ls, "decision", "no-such-project", "x", nil), "not found")
	if denied := layered.refused("add_entry", layered.entry(ls, "decision", "garden", "x", nil), "not found"); denied != missing {
		t.Errorf("a denied folder and a missing project answer differently:\n%s\n%s", denied, missing)
	}

	// Every type lands where a space or a plain project grant lets it.
	plain := f.agent(t, "plain", anAgent, on("projects/garden/", identity.Write))
	ps := plain.checkIn("home", "garden", nil)
	for typ, folder := range map[string]string{"note": "notes", "log": "notes", "decision": "decisions", "claim": "claims"} {
		for a, session := range map[*agent]string{writer: s, plain: ps} {
			path := a.add(session, typ, "garden", "x", map[string]any{"expires_minutes": 5})
			if !strings.HasPrefix(path, "projects/garden/"+folder+"/") {
				t.Errorf("a %s landed at %s", typ, path)
			}
		}
	}

	// A grant on the folder alone is enough for an entry that lands there.
	noter := f.agent(t, "noter", anAgent, on("projects/garden/", identity.Read), on("projects/garden/notes/", identity.Write))
	noter.add(noter.checkIn("home", "garden", nil), "log", "garden", "watered", nil)
}

func TestSupersedeNeedsWriteOnTheEarlierEntry(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	s := writer.create("garden", "Garden", "")
	decision := writer.add(s, "decision", "garden", "Tomatoes in bed 1", nil)
	claim := writer.add(s, "claim", "garden", "digging bed 2", map[string]any{"expires_minutes": 60})

	fixed := f.agent(t, "fixed", anAgent, on("projects/garden/", identity.Write), on(decision, identity.Read), on(claim, identity.Read))
	fs := fixed.checkIn("home", "garden", nil)
	missing := fixed.refused("add_entry", fixed.entry(fs, "decision", "garden", "x", map[string]any{"supersedes": "projects/garden/decisions/nothing.md"}), "not found")
	if denied := fixed.refused("add_entry", fixed.entry(fs, "decision", "garden", "x", map[string]any{"supersedes": decision}), "not found"); denied != missing {
		t.Errorf("a denied entry and a missing one answer differently:\n%s\n%s", denied, missing)
	}
	fixed.refused("add_entry", fixed.entry(fs, "claim", "garden", "released", map[string]any{"supersedes": claim}), "not found")

	// A plain project grant still supersedes another agent's entry.
	plain := f.agent(t, "plain", anAgent, on("projects/garden/", identity.Write))
	plain.add(plain.checkIn("home", "garden", nil), "decision", "garden", "Bed 3", map[string]any{"supersedes": decision})
}

func TestCheckInLeavesOutWhatTheCallerCannotRead(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	s := writer.create("garden", "Garden", "The vegetable beds")
	open := writer.add(s, "claim", "garden", "digging bed 2", map[string]any{"expires_minutes": 60})
	closed := writer.add(s, "claim", "garden", "burying the chest", map[string]any{"expires_minutes": 60})

	partial := f.agent(t, "partial", anAgent, homeGrant(identity.Read),
		on("projects/index.md", identity.None), on("projects/garden/brief.md", identity.None), on(closed, identity.None))
	out := partial.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "look around"})
	if out["context"] != "" || out["context_kind"] != "brief" {
		t.Errorf("check_in gives a closed brief: %v", out)
	}
	claims, _ := out["claims"].([]any)
	if len(claims) != 1 || claims[0].(map[string]any)["path"] != open {
		t.Errorf("claims = %v, want %s only", claims, open)
	}
	if out := partial.ok("check_in", map[string]any{"space": "home", "intent": "look around"}); out["context"] != "" {
		t.Errorf("check_in gives a closed registry: %v", out)
	}

	plain := f.agent(t, "plain", anAgent, on("projects/garden/", identity.Read))
	out = plain.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "look around"})
	if claims, _ := out["claims"].([]any); len(claims) != 2 || !strings.Contains(fmt.Sprint(out["context"]), "The vegetable beds") {
		t.Errorf("a plain project grant gets %v", out)
	}
}

func TestNewProjectNeedsWriteOnItsPath(t *testing.T) {
	f := newFixture(t)
	create := func(slug string) map[string]any {
		return map[string]any{"space": "home", "project": slug, "intent": "start", "new_project": map[string]any{"name": slug}}
	}
	for path, slug := range map[string]string{"projects/": "shed", "projects/barn/": "barn", "projects/loft/brief.md": "loft"} {
		a := f.agent(t, "for-"+slug, anAgent, homeGrant(identity.Write), on(path, identity.Read))
		if _, body, isErr := a.call("check_in", create(slug)); !isErr || !strings.Contains(body, "not found") {
			t.Errorf("with %s read-only: %s, want not found", path, body)
		}
		if _, err := f.home.Read(context.Background(), "projects/"+slug+".json"); err == nil {
			t.Errorf("with %s read-only the project was created", path)
		}
	}

	// Write on the project alone does not create it, as before. A grant on
	// the space does, and so does the curator.
	narrow := f.agent(t, "narrow", anAgent, on("projects/yard/", identity.Write))
	narrow.refused("check_in", create("yard"), "not found")
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	if out := writer.ok("check_in", create("yard")); !strings.Contains(fmt.Sprint(out["context"]), "yard") {
		t.Errorf("check_in with new_project = %v", out)
	}
	curator := f.agent(t, "keeper", theCurator)
	curator.ok("check_in", create("pond"))
}

func TestASessionNamesNoFileOfAnotherSpace(t *testing.T) {
	f := newFixture(t)
	w := f.agent(t, "scribe", anAgent, homeGrant(identity.Write), identity.Grant{Space: "work", Access: identity.Write})
	s := w.create("garden", "Garden", "")
	w.checkIn("work", "merger", map[string]any{"new_project": map[string]any{"name": "Merger"}})
	w.ok("read", map[string]any{"space": "work", "path": "projects/merger/brief.md", "session": s})
	w.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md", "session": s})
	viewer := f.agent(t, "viewer", anAgent, homeGrant(identity.Read))
	out := fmt.Sprint(viewer.ok("sessions", map[string]any{"since": "2020-01-01"}))
	if strings.Contains(out, "merger") || !strings.Contains(out, "projects/garden/brief.md") {
		t.Errorf("sessions = %v, want the file in home and not the one in work", out)
	}
}
