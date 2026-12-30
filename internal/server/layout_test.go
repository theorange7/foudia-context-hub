package server_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestSpareBecomesASpace(t *testing.T) {
	f := newFixture(t)
	used := memory.New("spare-1")
	if _, err := used.Write(context.Background(), "files/old.md", []byte("left over"), storage.Always()); err != nil {
		t.Fatal(err)
	}
	f.spares = map[string]storage.Store{"spare-1": used, "spare-2": memory.New("spare-2"), "spare-3": memory.New("spare-3")}
	f.start(t)
	ctx := context.Background()

	for _, bad := range [][2]string{{"Not a slug", ""}, {"", ""}, {"../home", ""}, {"home", ""}, {"garden", "two\nlines"}} {
		if _, err := f.hub.AddSpace(ctx, bad[0], bad[1]); !errors.Is(err, server.ErrSpace) {
			t.Errorf("AddSpace(%q, %q) = %v", bad[0], bad[1], err)
		}
	}
	// The one that holds files is passed over.
	if got, err := f.hub.AddSpace(ctx, "garden", "Beds and seeds"); err != nil || got != "spare-2" {
		t.Fatalf("AddSpace = %q, %v, want spare-2", got, err)
	}
	a := f.agent(t, "scribe", anAgent, identity.Grant{Space: "garden", Access: identity.Write})
	s := a.checkIn("garden", "beds", map[string]any{"new_project": map[string]any{"name": "Beds"}})
	note := a.ok("add_entry", map[string]any{"session": s, "write_id": a.writeID(), "type": "note", "project": "beds", "text": "sow in March"})

	f.start(t)
	b := f.agent(t, "reader", anAgent, identity.Grant{Space: "garden", Access: identity.Read})
	if got := b.ok("read", map[string]any{"space": "garden", "path": note["path"]}); !strings.Contains(got["text"].(string), "sow in March") {
		t.Errorf("after a restart the note reads %v", got)
	}
	if got := f.hub.Description("garden"); got != "Beds and seeds" {
		t.Errorf("description = %q", got)
	}
	if _, err := f.hub.AddSpace(ctx, "work-two", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.hub.AddSpace(ctx, "work-three", ""); !errors.Is(err, server.ErrSpace) {
		t.Errorf("a spare that holds files became a space: %v", err)
	}

	// The hub does not start without a space it promised to serve.
	gone := f.spares["spare-2"]
	delete(f.spares, "spare-2")
	if err := f.tryStart(); err == nil || !strings.Contains(err.Error(), "garden") {
		t.Errorf("start without the space's container: %v", err)
	}

	// A closed space may be deleted for good. Its name is then free.
	f.spares["spare-2"] = gone
	f.start(t)
	if err := f.hub.CloseSpace(ctx, "garden"); err != nil {
		t.Fatal(err)
	}
	delete(f.spares, "spare-2")
	f.spares["spare-4"] = memory.New("spare-4")
	f.start(t)
	if got := f.hub.ClosedSpaces(); len(got) != 0 {
		t.Errorf("a deleted space is still listed: %+v", got)
	}
	if got, err := f.hub.AddSpace(ctx, "garden", ""); err != nil || got != "spare-4" {
		t.Fatalf("AddSpace after a deletion = %q, %v", got, err)
	}
	f.start(t)
	if _, open := f.hub.Space("garden"); !open {
		t.Error("the new garden is gone after a restart")
	}
}

func TestClosedSpaceKeepsItsFiles(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	keeper := f.agent(t, "keeper", theCurator)
	s := a.checkIn("home", "garden", map[string]any{"new_project": map[string]any{"name": "Garden"}})
	note := a.ok("add_entry", map[string]any{"session": s, "write_id": a.writeID(), "type": "note", "project": "garden", "text": "sow in March"})
	read := map[string]any{"space": "home", "path": note["path"]}
	entry := func() map[string]any {
		return map[string]any{"session": s, "write_id": a.writeID(), "type": "note", "project": "garden", "text": "one more"}
	}

	if err := f.hub.CloseSpace(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	// The grant is still there, and the space is shut all the same.
	a.refused("read", read, "not found")
	a.refused("add_entry", entry(), "not found")
	keeper.refused("read", read, "not found")
	keeper.refused("list", map[string]any{"space": "home"}, "not found")
	if got := f.hub.SpaceSlugs(); !slices.Equal(got, []string{"work"}) {
		t.Errorf("open spaces = %v", got)
	}
	for _, name := range []string{"work", "home", "nowhere"} { // the last one, a closed one, none
		if err := f.hub.CloseSpace(ctx, name); !errors.Is(err, server.ErrSpace) {
			t.Errorf("CloseSpace(%s) = %v", name, err)
		}
	}
	if err := f.hub.CheckNewSpace("home", ""); err == nil || !strings.Contains(err.Error(), "Reopen") {
		t.Errorf("a new space may take a closed one's name: %v", err)
	}
	if err := f.hub.ReopenSpace(ctx, "work"); !errors.Is(err, server.ErrSpace) {
		t.Errorf("an open space was reopened: %v", err)
	}
	if err := f.hub.ReopenSpace(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	a.ok("read", read)
	a.ok("add_entry", entry())

	// Closed outlives a restart, and so do the files.
	if err := f.hub.CloseSpace(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	a = f.agent(t, "second", anAgent, homeGrant(identity.Write))
	a.refused("read", read, "not found")
	if got := f.hub.ClosedSpaces(); len(got) != 1 || got[0].Name != "home" || got[0].Since.IsZero() {
		t.Errorf("closed spaces = %+v", got)
	}
	if err := f.hub.ReopenSpace(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	a.ok("read", read)
}

// broken fails every write to the key down.
type broken struct {
	storage.Store
	down string
}

func (b *broken) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if b.down != "" && key == b.down {
		return "", errors.New("connection reset")
	}
	return b.Store.Write(ctx, key, data, cond)
}

// A change that cannot be saved is not made.
func TestSpacesStayWhenStorageFails(t *testing.T) {
	f := newFixture(t)
	s := &broken{Store: f.instance}
	f.front = s
	f.spares = map[string]storage.Store{"spare-1": memory.New("spare-1")}
	f.start(t)
	ctx := context.Background()
	s.down = "state/spaces"
	if _, err := f.hub.AddSpace(ctx, "garden", ""); err == nil {
		t.Error("the space was added")
	}
	if err := f.hub.CloseSpace(ctx, "work"); err == nil {
		t.Error("the space was closed")
	}
	if got := f.hub.SpaceSlugs(); !slices.Equal(got, []string{"home", "work"}) || len(f.hub.Spares()) != 1 {
		t.Errorf("spaces = %v, spares = %v", got, f.hub.Spares())
	}
	s.down = ""
	if _, err := f.hub.AddSpace(ctx, "garden", ""); err != nil {
		t.Errorf("the spare is spoilt: %v", err)
	}
	if err := f.hub.CloseSpace(ctx, "garden"); err != nil {
		t.Fatal(err)
	}
	s.down = "state/spaces"
	if err := f.hub.ReopenSpace(ctx, "garden"); err == nil || len(f.hub.ClosedSpaces()) != 1 {
		t.Error("the space was reopened")
	}
}

// Requests go on while the owner changes the spaces.
func TestSpacesChangeUnderLoad(t *testing.T) {
	f := newFixture(t)
	a := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	s := a.checkIn("home", "garden", map[string]any{"new_project": map[string]any{"name": "Garden"}})
	var wrote int
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 40 {
			if _, _, failed := a.call("add_entry", map[string]any{"session": s, "write_id": a.writeID(), "type": "note", "project": "garden", "text": "x"}); !failed {
				wrote++
			}
		}
	})
	wg.Go(func() {
		for range 40 {
			if err := f.hub.CloseSpace(context.Background(), "home"); err != nil {
				t.Error(err)
			}
			if err := f.hub.ReopenSpace(context.Background(), "home"); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	sp, _ := f.hub.Space("home")
	entries := 0
	for cursor := ""; ; {
		page, err := f.home.List(context.Background(), "files/projects/garden/notes/", cursor, 1000)
		if err != nil {
			t.Fatal(err)
		}
		entries += len(page.Keys)
		if cursor = page.Next; cursor == "" {
			break
		}
	}
	if entries != wrote {
		t.Errorf("%d notes are stored and %d were accepted", entries, wrote)
	}
	if err := sp.Reconcile(context.Background()); err != nil {
		t.Error(err)
	}
}

// gate holds the next write to the audit chain until it is let go.
type gate struct {
	storage.Store
	mu   sync.Mutex
	held chan struct{} // closed once a write waits
	let  chan struct{}
}

func (g *gate) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	g.mu.Lock()
	held := g.held
	if strings.HasPrefix(key, "audit/") {
		g.held = nil
	} else {
		held = nil
	}
	g.mu.Unlock()
	if held != nil {
		close(held)
		<-g.let
	}
	return g.Store.Write(ctx, key, data, cond)
}

// A write that was under way when its space closed still ends well, also
// when the space is open again before it does.
func TestAWriteOutlivesACloseAndReopen(t *testing.T) {
	f := newFixture(t)
	g := &gate{Store: memory.New("spare-1"), let: make(chan struct{})}
	f.spares = map[string]storage.Store{"spare-1": g}
	f.start(t)
	ctx := context.Background()
	if _, err := f.hub.AddSpace(ctx, "garden", ""); err != nil {
		t.Fatal(err)
	}
	a := f.agent(t, "scribe", anAgent, identity.Grant{Space: "garden", Access: identity.Write})
	s := a.checkIn("garden", "beds", map[string]any{"new_project": map[string]any{"name": "Beds"}})
	b := f.agent(t, "second", anAgent, identity.Grant{Space: "garden", Access: identity.Write})
	bs := b.checkIn("garden", "beds", nil)
	held := make(chan struct{})
	g.mu.Lock()
	g.held = held
	g.mu.Unlock()
	var wg sync.WaitGroup
	write := func(a *agent, session, id string) {
		wg.Go(func() {
			if _, text, failed := a.call("add_entry", map[string]any{"session": session, "write_id": id, "type": "note", "project": "beds", "text": "from " + id}); failed {
				t.Errorf("%s: %s", id, text)
			}
		})
	}
	write(a, s, "write-0001")
	<-held
	if err := f.hub.CloseSpace(ctx, "garden"); err != nil {
		t.Fatal(err)
	}
	if err := f.hub.ReopenSpace(ctx, "garden"); err != nil {
		t.Fatal(err)
	}
	write(b, bs, "write-0002")
	time.Sleep(200 * time.Millisecond) // long enough for it to pass, if it could
	close(g.let)
	wg.Wait()
}
