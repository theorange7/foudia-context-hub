package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// counted counts the reads and lists that reach a store.
type counted struct {
	storage.Store
	mu    sync.Mutex
	calls []string
}

func (c *counted) add(call string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
}

func (c *counted) Read(ctx context.Context, key string) (storage.Object, error) {
	c.add("read " + key)
	return c.Store.Read(ctx, key)
}

func (c *counted) List(ctx context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	c.add("list " + prefix)
	return c.Store.List(ctx, prefix, cursor, limit)
}

// take returns how many calls contained each of the words since the last
// take.
func (c *counted) take(words ...string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]int, len(words))
	for _, call := range c.calls {
		for i, w := range words {
			if strings.Contains(call, w) {
				out[i]++
			}
		}
	}
	c.calls = nil
	return out
}

// pile is a hub whose stores are counted and whose clock the test moves.
type pile struct {
	*monitored
	instance, home *counted
}

func newPile(t *testing.T) *pile {
	t.Helper()
	p := &pile{
		monitored: &monitored{fixture: &fixture{alerts: &alert.Recorder{}}, time: time.Date(2026, 1, 20, 9, 0, 0, 0, time.UTC)},
		instance:  &counted{Store: memory.New("instance")}, home: &counted{Store: memory.New("home")},
	}
	p.identity = identity.NewRegistry(p.instance, p.now)
	return p
}

// restart starts the hub, for the first time or again.
func (p *pile) restart(t *testing.T) {
	t.Helper()
	hub, err := server.New(context.Background(), server.Options{
		Version: "test", Identity: p.identity, Instance: p.instance, Spaces: map[string]storage.Store{"home": p.home},
		Alerts: p.alerts, Now: p.now, Limits: server.Limits{PerCredential: 100_000, RateSpike: 100_000},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(hub.Handler())
	t.Cleanup(ts.Close)
	p.hub, p.url = hub, ts.URL
}

func put(t *testing.T, s storage.Store, key string, v any) {
	t.Helper()
	data, ok := v.([]byte)
	if !ok {
		var err error
		if data, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Write(context.Background(), key, data, storage.Always()); err != nil {
		t.Fatal(err)
	}
}

// storeClaims puts claims in the store as an earlier version of the hub did.
func (p *pile) storeClaims(t *testing.T, alias string, n int, expires time.Time) {
	t.Helper()
	for i := range n {
		path := fmt.Sprintf("projects/garden/claims/20260119-%06d-%s.md", i, alias)
		put(t, p.home, "files/"+path, []byte("old work"))
		put(t, p.home, "meta/"+path+".json", map[string]any{"kind": "entry", "type": "claim", "created_by": alias, "expires": expires})
	}
}

func (p *pile) refusals(t *testing.T, alias, outcome string) int {
	t.Helper()
	n := 0
	sp, _ := p.hub.Space("home")
	for seq := uint64(1); seq <= sp.Chain().Last(); seq++ {
		r, err := sp.Chain().Read(t.Context(), seq)
		if err != nil {
			t.Fatal(err)
		}
		if r.Alias == alias && r.Outcome == outcome {
			n++
		}
	}
	return n
}

func claimsOf(out map[string]any) map[string]int {
	got := map[string]int{}
	list, _ := out["claims"].([]any)
	for _, c := range list {
		got[c.(map[string]any)["alias"].(string)]++
	}
	return got
}

func TestDeadClaimsAreReadOnceAfterAStart(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	writer := p.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	session := writer.create("garden", "Garden", "Beds")
	writer.add(session, "claim", "garden", "digging bed 2", map[string]any{"expires_minutes": 60})
	p.storeClaims(t, "past", 400, p.now().Add(-time.Hour))

	p.home.take()
	p.restart(t)
	if n := p.home.take("/claims/"); n[0] > 5 {
		t.Errorf("the start made %d store calls for claims, want those of the last write alone", n[0])
	}
	reader := p.agent(t, "lookout", anAgent, homeGrant(identity.Read))
	look := map[string]any{"space": "home", "project": "garden", "intent": "look"}
	for i := range 4 {
		out := reader.ok("check_in", look)
		if got := claimsOf(out); got["scribe"] != 1 || len(got) != 1 || out["claims_note"] != nil {
			t.Errorf("check-in %d: claims = %v, note = %v", i+1, got, out["claims_note"])
		}
		n := p.home.take("/claims/", "")
		if i == 0 && n[0] > 410 {
			t.Errorf("the first check-in made %d store calls for claims", n[0])
		}
		if i > 0 && (n[0] != 0 || n[1] > 5) {
			t.Errorf("check-in %d made %d store calls for claims and %d in all", i+1, n[0], n[1])
		}
	}
}

func TestLiveClaimsLeftOutAreCounted(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	writer := p.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	session := writer.create("garden", "Garden", "Beds")
	writer.add(session, "claim", "garden", "digging bed 2", map[string]any{"expires_minutes": 60})
	p.storeClaims(t, "past", 130, p.now().Add(time.Hour))
	p.restart(t)

	open := p.agent(t, "lookout", anAgent, homeGrant(identity.Read))
	out := open.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "look"})
	if got := claimsOf(out); got["scribe"] != 1 || got["past"] != 50 {
		t.Errorf("claims = %v, want one by scribe and 50 by past", got)
	}
	if note, _ := out["claims_note"].(string); !strings.Contains(note, "80 more") || !strings.Contains(note, "projects/garden/claims/") {
		t.Errorf("note = %q, want it to count the 80 left out", note)
	}
	// The count is of what the caller may read.
	narrow := p.agent(t, "narrow", anAgent, homeGrant(identity.Read), on("projects/garden/claims/", identity.None))
	if out := narrow.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "look"}); out["claims"] != nil || out["claims_note"] != nil {
		t.Errorf("a caller with no access sees %v and %v", out["claims"], out["claims_note"])
	}
}

func TestClaimCapsAreForOneCredential(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	busy := p.agent(t, "busy", anAgent, homeGrant(identity.Write))
	calm := p.agent(t, "calm", anAgent, homeGrant(identity.Write))
	session, other := busy.create("garden", "Garden", "Beds"), calm.checkIn("home", "garden", nil)
	claim := func(a *agent, session string, extra map[string]any) map[string]any {
		args := map[string]any{"session": session, "write_id": a.writeID(), "type": "claim", "project": "garden", "text": "digging"}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}
	hour := map[string]any{"expires_minutes": 60}
	var last map[string]any
	for range 50 {
		last = busy.ok("add_entry", claim(busy, session, hour))
	}
	busy.refused("add_entry", claim(busy, session, hour), "50 live claims")
	if n := p.refusals(t, "busy", "over_limit"); n != 1 {
		t.Errorf("%d refusals on the chain, want 1", n)
	}
	calm.ok("add_entry", claim(calm, other, hour))
	busy.ok("add_entry", map[string]any{"session": session, "write_id": busy.writeID(), "type": "note", "project": "garden", "text": "x"})

	// Replacing a claim is no new one, and releasing one makes room.
	next := busy.ok("add_entry", claim(busy, session, map[string]any{"expires_minutes": 60, "supersedes": last["path"]}))
	busy.ok("add_entry", claim(busy, session, map[string]any{"supersedes": next["path"]}))
	busy.ok("add_entry", claim(busy, session, hour))
	busy.refused("add_entry", claim(busy, session, hour), "50 live claims")

	// The cap holds after a restart, and the claims run out.
	p.restart(t)
	busy.cs = p.connect(t, busy.token)
	calm.cs = p.connect(t, calm.token)
	session = busy.checkIn("home", "garden", nil)
	busy.refused("add_entry", claim(busy, session, hour), "50 live claims")
	if got := claimsOf(calm.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "look"})); got["busy"] != 50 || got["calm"] != 1 {
		t.Errorf("claims = %v", got)
	}
	p.pass(time.Hour)
	session = busy.checkIn("home", "garden", nil)

	// Claims that stand for a minute do not get round it.
	made := 0
	for range 200 {
		_, body, refused := busy.call("add_entry", claim(busy, session, map[string]any{"expires_minutes": 1}))
		if !refused {
			made++
		} else if !strings.Contains(body, "live claims") {
			t.Fatalf("refusal = %s", body)
		}
		if made == 50 {
			p.pass(time.Minute)
			break
		}
	}
	for range 200 {
		_, body, refused := busy.call("add_entry", claim(busy, session, map[string]any{"expires_minutes": 1}))
		if refused {
			if !strings.Contains(body, "too many claims") {
				t.Fatalf("refusal = %s", body)
			}
			break
		}
		made++
	}
	if made > 70 {
		t.Errorf("%d claims in a minute", made)
	}
	other = calm.checkIn("home", "garden", nil)
	calm.ok("add_entry", claim(calm, other, hour))
	p.pass(30 * time.Second)
	busy.ok("add_entry", claim(busy, session, map[string]any{"expires_minutes": 1}))
}

func TestCheckInCapIsShortAndForOneCredential(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	busy := p.agent(t, "busy", anAgent, homeGrant(identity.Read))
	calm := p.agent(t, "calm", anAgent, homeGrant(identity.Read))
	look := map[string]any{"space": "home", "intent": "look"}
	var session string
	for range 60 {
		session = busy.checkIn("home", "", nil)
	}
	busy.refused("check_in", look, "session handle you have")
	if n := p.refusals(t, "busy", "over_limit"); n != 1 {
		t.Errorf("%d refusals on the chain, want 1", n)
	}
	calm.ok("check_in", look)
	if out := busy.ok("list", map[string]any{"space": "home", "session": session}); out["reminder"] != nil {
		t.Errorf("the last session stopped working: %v", out["reminder"])
	}
	p.pass(15 * time.Second)
	busy.ok("check_in", look)
	busy.refused("check_in", look, "session handle you have")
}

func (p *pile) storeSessions(t *testing.T, day string, n int) {
	t.Helper()
	opened, _ := time.Parse("2006-01-02", day)
	for i := range n {
		handle := fmt.Sprintf("s_%s%024d", strings.ReplaceAll(day, "-", ""), i)
		at := opened.Add(time.Duration(i) * time.Second)
		put(t, p.instance, "sessions/"+day+"/"+handle+".json", map[string]any{
			"handle": handle, "credential": "past", "alias": "past", "space": "home", "intent": "old", "opened": at, "last_activity": at, "closed": at,
		})
	}
}

func aliases(out map[string]any) map[string]int {
	got := map[string]int{}
	for _, s := range out["sessions"].([]any) {
		got[s.(map[string]any)["alias"].(string)]++
	}
	return got
}

func TestAPileOfSessionsBoundsWhatIsRead(t *testing.T) {
	p := newPile(t)
	p.storeSessions(t, "2026-01-10", 2000)
	p.storeSessions(t, "2026-01-19", 2000)
	p.storeSessions(t, "2026-01-20", 2000)
	p.restart(t)
	if n := p.instance.take("read sessions/", "list sessions/"); n[0] > 5000 || n[1] > 20 {
		t.Errorf("the start read %d sessions and made %d listings", n[0], n[1])
	}
	reader := p.agent(t, "lookout", anAgent, homeGrant(identity.Read))
	mine := reader.checkIn("home", "", nil)
	for _, since := range []string{"2020-01-01", "2026-01-20", "2026-01-20T08:59:00Z"} {
		p.instance.take()
		out := reader.ok("sessions", map[string]any{"since": since, "session": mine})
		if n := p.instance.take("read sessions/", "list sessions/"); n[0] > 500 || n[1] > 20 {
			t.Errorf("since %s: read %d sessions with %d listings", since, n[0], n[1])
		}
		if got := aliases(out); got["lookout"] != 1 || len(out["sessions"].([]any)) > 200 {
			t.Errorf("since %s: sessions by %v, want the caller's own among them", since, got)
		}
		if out["truncated"] != true {
			t.Errorf("since %s: the view does not say that it is cut", since)
		}
	}
}

func TestSessionsShareTheViewAcrossAgents(t *testing.T) {
	p := newPile(t)
	p.restart(t)
	busy := p.agent(t, "busy", anAgent, homeGrant(identity.Read))
	calm := p.agent(t, "calm", anAgent, homeGrant(identity.Read))
	for range 5 {
		for range 60 {
			busy.checkIn("home", "", nil)
		}
		p.pass(15 * time.Minute)
	}
	calm.checkIn("home", "", nil)
	out := calm.ok("sessions", map[string]any{"since": "2026-01-20", "space": "home"})
	if got := aliases(out); got["calm"] != 1 || got["busy"] != 199 || out["truncated"] != true {
		t.Errorf("sessions by %v, truncated %v", got, out["truncated"])
	}
	// The oldest that fit are shown, so a later date shows the rest.
	out = calm.ok("sessions", map[string]any{"since": "2026-01-20T09:46:00Z"})
	if got := aliases(out); got["calm"] != 1 || got["busy"] < 60 || out["truncated"] != nil {
		t.Errorf("since later: sessions by %v, truncated %v", got, out["truncated"])
	}

	// A session goes on after a restart, and its record stays one.
	session := calm.checkIn("home", "", nil)
	p.restart(t)
	calm.cs = p.connect(t, calm.token)
	if out := calm.ok("list", map[string]any{"space": "home", "session": session}); out["reminder"] != nil {
		t.Errorf("the session ended with the restart: %v", out["reminder"])
	}
}
