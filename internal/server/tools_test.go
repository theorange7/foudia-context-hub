package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/server"
)

// agent drives the hub as one enrolled credential and keeps every response
// body it saw.
type agent struct {
	t      *testing.T
	token  string
	cs     *mcp.ClientSession
	bodies []string
	n      int
}

func (f *fixture) agent(t *testing.T, alias string, curator bool, grants ...identity.Grant) *agent {
	t.Helper()
	token := f.enrol(t, alias, curator, grants...)
	path := server.AgentPath
	if curator {
		path = server.CuratorPath
	}
	return &agent{t: t, token: token, cs: f.connectAt(t, token, path)}
}

func (a *agent) writeID() string {
	a.n++
	return fmt.Sprintf("test-write-%04d", a.n)
}

// call runs a tool. It returns the structured result, the raw body and
// whether the tool reported an error.
func (a *agent) call(tool string, args map[string]any) (map[string]any, string, bool) {
	a.t.Helper()
	res, err := a.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		a.t.Fatalf("%s: %v", tool, err)
	}
	body := resultJSON(a.t, res)
	a.bodies = append(a.bodies, body)
	var out map[string]any
	if !res.IsError {
		raw, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(raw, &out)
	}
	return out, body, res.IsError
}

func (a *agent) ok(tool string, args map[string]any) map[string]any {
	a.t.Helper()
	out, body, isErr := a.call(tool, args)
	if isErr {
		a.t.Fatalf("%s failed: %s", tool, body)
	}
	return out
}

func (a *agent) refused(tool string, args map[string]any, want string) string {
	a.t.Helper()
	_, body, isErr := a.call(tool, args)
	if !isErr {
		a.t.Fatalf("%s succeeded, want a refusal containing %q: %s", tool, want, body)
	}
	if !strings.Contains(body, want) {
		a.t.Fatalf("%s refusal = %s, want it to contain %q", tool, body, want)
	}
	return body
}

func (a *agent) checkIn(space, project string, extra map[string]any) string {
	a.t.Helper()
	args := map[string]any{"space": space, "intent": "test session"}
	if project != "" {
		args["project"] = project
	}
	for k, v := range extra {
		args[k] = v
	}
	return a.ok("check_in", args)["session"].(string)
}

func homeGrant(access identity.Access) identity.Grant {
	return identity.Grant{Space: "home", Access: access}
}

func TestAgentToolsEndToEnd(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	reader := f.agent(t, "lookout", anAgent, homeGrant(identity.Read))

	// The agent endpoint has eight tools.
	tools, err := writer.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 8 {
		t.Fatalf("the agent endpoint has %d tools, want 8", len(tools.Tools))
	}

	// A project is created through check_in.
	session := writer.checkIn("home", "garden", map[string]any{"new_project": map[string]any{"name": "Garden", "summary": "The vegetable beds"}})
	brief := writer.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md", "session": session})
	if brief["kind"] != "curated" || brief["created_by"] != "scribe" || brief["reminder"] != nil {
		t.Errorf("brief = %v", brief)
	}

	// A write needs a live session handle. A read without one succeeds and
	// carries a reminder.
	writer.refused("add_entry", map[string]any{"session": "s_nope", "write_id": writer.writeID(), "type": "note", "text": "x"}, "check_in")
	if out := writer.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md"}); !strings.Contains(fmt.Sprint(out["reminder"]), "check_in") {
		t.Errorf("a read with no session carries no reminder: %v", out)
	}

	// Entries, a decision that supersedes another, a claim and a checkpoint.
	note := writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "note", "project": "garden", "title": "Soil", "text": "pH 6.5"})
	d1 := writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "decision", "project": "garden", "text": "Tomatoes in bed 1"})
	d2 := writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "decision", "project": "garden", "text": "Bed 3 instead", "supersedes": d1["path"]})
	if old := writer.ok("read", map[string]any{"space": "home", "path": d1["path"], "session": session}); old["superseded_by"] != d2["path"] || old["text"] != "Tomatoes in bed 1" {
		t.Errorf("earlier decision = %v", old)
	}
	writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "claim", "project": "garden", "text": "digging bed 2", "expires_minutes": 60})
	writer.ok("checkpoint", map[string]any{"session": session, "write_id": writer.writeID(), "text": "chose bed 3 for tomatoes"})
	inbox := writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "note", "text": "loose thought"})
	if !strings.HasPrefix(inbox["path"].(string), "inbox/") {
		t.Errorf("an entry with no project landed at %v", inbox["path"])
	}

	// A repeated write ID returns the first result.
	id := writer.writeID()
	first := writer.ok("add_entry", map[string]any{"session": session, "write_id": id, "type": "note", "project": "garden", "text": "once"})
	again := writer.ok("add_entry", map[string]any{"session": session, "write_id": id, "type": "note", "project": "garden", "text": "twice"})
	if again["path"] != first["path"] || again["duplicate"] != true {
		t.Errorf("repeat = %v, want the first result %v", again, first)
	}

	// A shared page: create, edit on the fingerprint, and a stale edit that
	// comes back with the current text and fingerprint.
	page := "projects/garden/plan.md"
	v1 := writer.ok("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": page, "text": "one"})
	v2 := writer.ok("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": page, "text": "two", "base_fingerprint": v1["fingerprint"]})
	stale := writer.refused("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": page, "text": "three", "base_fingerprint": v1["fingerprint"]}, "stale edit")
	if !strings.Contains(stale, v2["fingerprint"].(string)) || !strings.Contains(stale, "two") {
		t.Errorf("the stale rejection lacks the current text or fingerprint: %s", stale)
	}

	// The write rules hold over MCP: an entry is never edited and a writer
	// cannot edit a curated page.
	writer.refused("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": note["path"], "text": "x", "base_fingerprint": note["fingerprint"]}, "write rule")
	writer.refused("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": "projects/garden/brief.md", "text": "x", "base_fingerprint": brief["fingerprint"]}, "write rule")

	// A path is confined to its space.
	writer.refused("read", map[string]any{"space": "home", "path": "../work/secret.md"}, "not found")
	writer.refused("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": "/etc/passwd.md", "text": "x"}, "not found")

	// The reader checks in to the project, sees the live claim, reads and
	// lists, and cannot write.
	rs := reader.ok("check_in", map[string]any{"space": "home", "project": "garden", "intent": "sum up the week"})
	if claims, _ := rs["claims"].([]any); len(claims) != 1 || claims[0].(map[string]any)["alias"] != "scribe" {
		t.Errorf("claims at check-in = %v", rs["claims"])
	}
	rsession := rs["session"].(string)
	reader.refused("add_entry", map[string]any{"session": rsession, "write_id": reader.writeID(), "type": "note", "text": "x"}, "not found")
	listing := reader.ok("list", map[string]any{"space": "home", "prefix": "projects/garden/", "session": rsession})
	if items := listing["items"].([]any); len(items) < 6 {
		t.Errorf("listing has %d items: %v", len(items), items)
	}
	changes := reader.ok("list", map[string]any{"space": "home", "since": "2020-01-01", "session": rsession})
	var sawPlan bool
	for _, it := range changes["items"].([]any) {
		m := it.(map[string]any)
		if m["path"] == page {
			sawPlan = m["changed_by"] == "scribe" && m["fingerprint"] == v2["fingerprint"]
		}
	}
	if !sawPlan {
		t.Errorf("changes since do not carry the page's newest state: %v", changes["items"])
	}

	// The session view: alias, space, project, intent, checkpoints, files
	// touched, start and end.
	view := reader.ok("sessions", map[string]any{"since": "2020-01-01", "session": rsession})
	sessions := view["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("session view has %d sessions, want 2: %v", len(sessions), sessions)
	}
	ws := sessions[0].(map[string]any)
	if ws["alias"] != "scribe" || ws["space"] != "home" || ws["project"] != "garden" || ws["intent"] != "test session" || ws["start"] == nil {
		t.Errorf("writer's session = %v", ws)
	}
	if cps, _ := ws["checkpoints"].([]any); len(cps) != 1 || cps[0].(map[string]any)["text"] != "chose bed 3 for tomatoes" {
		t.Errorf("checkpoints = %v", ws["checkpoints"])
	}
	if written, _ := ws["written"].([]any); len(written) < 6 {
		t.Errorf("files written = %v", ws["written"])
	}
	if read, _ := ws["read"].([]any); len(read) == 0 {
		t.Errorf("files read = %v", ws["read"])
	}

	// A flagged vendor or model name goes through and raises an alert.
	writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "note", "project": "garden", "text": "I ran this on model-x9 today"})
	var flagged int
	for _, al := range f.alerts.Alerts() {
		if al.Kind == alert.NameFlagged && al.Detail["word"] == "model-x9" && al.Detail["alias"] == "scribe" {
			flagged++
		}
	}
	if flagged != 1 {
		t.Errorf("name_flagged alerts = %d, want 1: %+v", flagged, f.alerts.Alerts())
	}

	// Every MCP response is free of registry fields. The one write that
	// named a model on purpose is the agent's own text, and no response
	// echoes it.
	for _, a := range []*agent{writer, reader} {
		for _, body := range a.bodies {
			for _, v := range registryValues {
				if strings.Contains(body, v) {
					t.Errorf("a response leaks the registry value %q: %s", v, body)
				}
			}
		}
	}

	// Every call left a record, and the space's chain verifies.
	n, err := audit.Verify(context.Background(), f.home)
	if err != nil || n < 20 {
		t.Errorf("Verify = %d, %v", n, err)
	}
}

// The device and the app's own label are on every record and log line of a
// call. They are in no file, no stamp and no alert.
func TestDeviceAndAppAreOnRecordOnly(t *testing.T) {
	f := newFixture(t)
	const device, app = "test-laptop", "Go-http-client/1.1"
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	session := writer.checkIn("home", "", nil)
	old := writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "decision", "text": "a model-x9 note"})
	writer.ok("add_entry", map[string]any{"session": session, "write_id": writer.writeID(), "type": "decision", "text": "a newer note", "supersedes": old["path"]})
	page := writer.ok("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": "plan.md", "text": "a plan"})
	writer.ok("edit_page", map[string]any{"session": session, "write_id": writer.writeID(), "path": "plan.md", "delete": true, "base_fingerprint": page["fingerprint"]})
	events := map[string]bool{}
	for _, r := range chainRecords(t, f.home) {
		events[r.Event] = true
		if r.Device != device || r.App != app {
			t.Errorf("record %d (%s %s) has the device %q and app %q", r.Seq, r.Tool, r.Event, r.Device, r.App)
		}
	}
	if !events["write"] || !events["remove"] || !events["supersede"] {
		t.Errorf("events on record = %v", events)
	}
	calls := 0
	for line := range strings.Lines(f.logs.String()) {
		if !strings.Contains(line, `"tool"`) {
			continue
		}
		calls++
		if !strings.Contains(line, `"device":"`+device+`"`) || !strings.Contains(line, `"app":"`+app+`"`) {
			t.Errorf("a call's log line lacks them: %s", line)
		}
	}
	if calls != 5 {
		t.Errorf("%d calls logged, want 5", calls)
	}
	all, err := f.home.List(context.Background(), "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range all.Keys {
		obj, err := f.home.Read(context.Background(), key)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(key, audit.Prefix) && (strings.Contains(string(obj.Data), device) || strings.Contains(string(obj.Data), app)) {
			t.Errorf("%s holds the device or the app: %s", key, obj.Data)
		}
	}
	if len(f.alerts.Alerts()) == 0 {
		t.Error("the flagged name raised no alert")
	}
	if got := fmt.Sprint(f.alerts.Alerts()); strings.Contains(got, device) || strings.Contains(got, app) {
		t.Errorf("an alert names the device or the app: %s", got)
	}
}

// An agent learns which spaces it can use and how. A space it cannot use is
// not mentioned, and an exception is not explained.
func TestSpacesTool(t *testing.T) {
	f := newFixture(t)
	whole := f.agent(t, "whole", anAgent, homeGrant(identity.Write), identity.Grant{Space: "work", Access: identity.Read}, identity.Grant{Space: "gone", Access: identity.Write})
	narrow := f.agent(t, "narrow", anAgent, homeGrant(identity.Write), identity.Grant{Space: "home", Path: "projects/tax/", Access: identity.None})
	folder := f.agent(t, "folder", anAgent, identity.Grant{Space: "work", Path: "inbox/", Access: identity.Read}, homeGrant(identity.None))
	nobody := f.agent(t, "nobody", anAgent)
	curator := f.agent(t, "keeper", theCurator)
	ctx := context.Background()
	if err := f.hub.Describe(ctx, "work", "Notes for Acme Garden"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"two\nlines", " padded", strings.Repeat("x", server.MaxDescription+1)} {
		if err := f.hub.Describe(ctx, "home", bad); err == nil {
			t.Errorf("the description %q was taken", bad)
		}
	}
	if err := f.hub.Describe(ctx, "nowhere", "x"); err == nil {
		t.Error("a space that is not there was described")
	}
	check := func(a *agent, want string) {
		t.Helper()
		got, err := json.Marshal(a.ok("spaces", map[string]any{})["spaces"])
		if err != nil || string(got) != want {
			t.Errorf("spaces = %s, %v, want %s", got, err, want)
		}
	}
	check(whole, `[{"access":"write","name":"home"},{"access":"read","description":"Notes for Acme Garden","name":"work"}]`)
	check(narrow, `[{"access":"partial","name":"home"}]`)
	check(folder, `[{"access":"partial","description":"Notes for Acme Garden","name":"work"}]`)
	check(nobody, `[]`)
	check(curator, `[{"access":"write","name":"home"},{"access":"write","description":"Notes for Acme Garden","name":"work"}]`)

	f.start(t)
	if got := f.hub.Description("work"); got != "Notes for Acme Garden" {
		t.Errorf("after a restart the description is %q", got)
	}
}

func TestScopesFilterListsAndSessions(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	narrow := f.agent(t, "narrow", anAgent,
		identity.Grant{Space: "home", Path: "projects/garden/", Access: identity.Read},
		identity.Grant{Space: "home", Path: "projects/garden/notes/", Access: identity.None})
	outsider := f.agent(t, "outsider", anAgent, identity.Grant{Space: "work", Access: identity.Read})

	gs := writer.checkIn("home", "garden", map[string]any{"new_project": map[string]any{"name": "Garden"}})
	note := writer.ok("add_entry", map[string]any{"session": gs, "write_id": writer.writeID(), "type": "note", "project": "garden", "text": "hidden from narrow"})
	ts := writer.checkIn("home", "tax", map[string]any{"new_project": map[string]any{"name": "Tax"}})
	writer.ok("add_entry", map[string]any{"session": ts, "write_id": writer.writeID(), "type": "note", "project": "tax", "text": "receipts"})

	// The most specific grant wins: the folder is readable, the notes
	// folder inside it is not, and the other project is not.
	narrow.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md"})
	denied := narrow.refused("read", map[string]any{"space": "home", "path": note["path"]}, "not found")
	missing := narrow.refused("read", map[string]any{"space": "home", "path": "projects/garden/notes/nothing-here.md"}, "not found")
	if denied != missing {
		t.Errorf("a denied path and a missing path answer differently:\n%s\n%s", denied, missing)
	}
	listing := narrow.ok("list", map[string]any{"space": "home"})
	for _, it := range listing["items"].([]any) {
		p := it.(map[string]any)["path"].(string)
		if !strings.HasPrefix(p, "projects/garden/") || strings.HasPrefix(p, "projects/garden/notes/") {
			t.Errorf("the listing shows %q, outside the caller's scopes", p)
		}
	}
	view := narrow.ok("sessions", map[string]any{"since": "2020-01-01"})
	sessions := view["sessions"].([]any)
	if len(sessions) != 1 || sessions[0].(map[string]any)["project"] != "garden" {
		t.Fatalf("session view = %v, want the garden session only", sessions)
	}
	for _, p := range sessions[0].(map[string]any)["written"].([]any) {
		if strings.HasPrefix(p.(string), "projects/garden/notes/") {
			t.Errorf("the session view shows %q, which the caller cannot read", p)
		}
	}

	// A caller with no grant in the space sees nothing of it.
	outsider.refused("list", map[string]any{"space": "home"}, "not found")
	if out := outsider.ok("sessions", map[string]any{"since": "2020-01-01"}); len(out["sessions"].([]any)) != 0 {
		t.Errorf("an outsider's session view = %v", out["sessions"])
	}
}

func TestCuratorEndpoint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	writer := f.agent(t, "scribe", anAgent,
		homeGrant(identity.Write), identity.Grant{Space: "home", Path: "projects/garden/plan.md", Access: identity.Write})
	curator := f.agent(t, "keeper", theCurator)

	tools, err := curator.cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 13 {
		t.Errorf("the curator endpoint has %d tools, want 13", len(tools.Tools))
	}

	ws := writer.checkIn("home", "garden", map[string]any{"new_project": map[string]any{"name": "Garden"}})
	page := "projects/garden/plan.md"
	v1 := writer.ok("edit_page", map[string]any{"session": ws, "write_id": writer.writeID(), "path": page, "text": "one"})
	writer.ok("edit_page", map[string]any{"session": ws, "write_id": writer.writeID(), "path": page, "text": "two", "base_fingerprint": v1["fingerprint"]})

	// A curator sign-in opens every space with no grant.
	cs := curator.checkIn("home", "garden", nil)
	brief := curator.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md", "session": cs})
	curator.ok("curate_page", map[string]any{"session": cs, "write_id": curator.writeID(), "path": "projects/garden/brief.md", "text": "# Garden\n\nCurated\n", "base_fingerprint": brief["fingerprint"]})

	// History and restore. The restore is a logged write.
	history := curator.ok("history", map[string]any{"space": "home", "path": page, "session": cs})
	if states := history["states"].([]any); len(states) != 2 || states[0].(map[string]any)["fingerprint"] != v1["fingerprint"] {
		t.Fatalf("history = %v", history["states"])
	}
	curator.ok("restore", map[string]any{"session": cs, "write_id": curator.writeID(), "path": page, "fingerprint": v1["fingerprint"]})
	if doc := curator.ok("read", map[string]any{"space": "home", "path": page, "session": cs}); doc["text"] != "one" || doc["edited_by"] != "keeper" {
		t.Errorf("after restore = %v", doc)
	}

	// A move reports the grant left on the old path.
	moved := curator.ok("move", map[string]any{"session": cs, "write_id": curator.writeID(), "from": page, "to": "projects/garden/pages/plan.md"})
	left, _ := moved["grants_left"].([]any)
	if len(left) != 1 || left[0].(map[string]any)["alias"] != "scribe" || left[0].(map[string]any)["path"] != page {
		t.Errorf("grants left = %v", moved["grants_left"])
	}

	// An archived project is read only on explicit request.
	curator.ok("set_project_state", map[string]any{"session": cs, "write_id": curator.writeID(), "project": "garden", "state": "archived"})
	writer.refused("read", map[string]any{"space": "home", "path": "projects/garden/brief.md", "session": ws}, "archived")
	writer.ok("read", map[string]any{"space": "home", "path": "projects/garden/brief.md", "session": ws, "include_archived": true})
	writer.refused("add_entry", map[string]any{"session": ws, "write_id": writer.writeID(), "type": "note", "project": "garden", "text": "x"}, "archived")
	if out := writer.ok("list", map[string]any{"space": "home", "prefix": "projects/garden/"}); len(out["items"].([]any)) != 0 {
		t.Errorf("an archived project shows in a listing: %v", out["items"])
	}

	// The curator connects at its own endpoint path, and a writer cannot.
	writerToken := f.enrol(t, "second-writer", anAgent, homeGrant(identity.Write))
	if res := post(t, f.url+server.CuratorPath, writerToken); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a writer at the curator endpoint: status %d, want 401", res.StatusCode)
	}
	curatorToken := f.enrol(t, "second-keeper", theCurator)
	if res := post(t, f.url+server.AgentPath, curatorToken); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a curator at the agent endpoint: status %d, want 401", res.StatusCode)
	}
	var wrong int
	for _, al := range f.alerts.Alerts() {
		if al.Kind == alert.BadCredential && al.Detail["reason"] == "wrong_endpoint" {
			wrong++
		}
	}
	if wrong != 2 {
		t.Errorf("wrong_endpoint alerts = %d, want 2", wrong)
	}

	for _, body := range curator.bodies {
		for _, v := range registryValues {
			if strings.Contains(body, v) {
				t.Errorf("a curator response leaks the registry value %q: %s", v, body)
			}
		}
	}
}

// The hub also serves clients that still use the initialize handshake.
func TestLegacyHandshake(t *testing.T) {
	f := newFixture(t)
	token := f.enrol(t, "legacy", anAgent, homeGrant(identity.Write))
	rpc := func(body string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, f.url+server.AgentPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", res.StatusCode, raw)
		}
		return string(raw)
	}
	init := rpc(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"old-client","version":"1"}}}`)
	if !strings.Contains(init, `"protocolVersion":"2025-06-18"`) || !strings.Contains(init, "check_in first") {
		t.Errorf("initialize result lacks the negotiated version or the instructions: %s", init)
	}
	out := rpc(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_in","arguments":{"space":"home","intent":"legacy client"}}}`)
	if !strings.Contains(out, `\"alias\":\"legacy\"`) && !strings.Contains(out, `"alias":"legacy"`) {
		t.Errorf("check_in over the legacy handshake: %s", out)
	}
}
