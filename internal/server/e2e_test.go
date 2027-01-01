package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// Synthetic registry values. No test may see them in an MCP response.
var registryValues = []string{"Acme Labs", "model-x9", "example-client", "test-laptop"}

type fixture struct {
	hub      *server.Hub
	url      string
	identity *identity.Registry
	instance *memory.Store
	home     *memory.Store
	front    storage.Store // stands before instance when set
	spares   map[string]storage.Store
	alerts   *alert.Recorder
	logs     *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		instance: memory.New("instance"),
		home:     memory.New("home"),
		alerts:   &alert.Recorder{},
		logs:     &bytes.Buffer{},
	}
	f.identity = identity.NewRegistry(f.instance, nil)
	f.start(t)
	return f
}

// start runs a hub over the fixture's stores. A second call stands in for a
// restart.
func (f *fixture) start(t *testing.T) {
	t.Helper()
	if err := f.tryStart(); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(f.hub.Handler())
	t.Cleanup(ts.Close)
	f.url = ts.URL
}

func (f *fixture) tryStart() error {
	var instance storage.Store = f.instance
	if f.front != nil {
		instance = f.front
	}
	hub, err := server.New(context.Background(), server.Options{
		Logger:    slog.New(slog.NewJSONHandler(f.logs, nil)),
		Version:   "test",
		Identity:  f.identity,
		Instance:  instance,
		Spaces:    map[string]storage.Store{"home": f.home, "work": memory.New("work")},
		Spares:    f.spares,
		Alerts:    f.alerts,
		FlagWords: []string{"Acme Labs", "model-x9"},
	})
	f.hub = hub
	return err
}

// The two kinds of credential a test can enrol.
const (
	anAgent    = false
	theCurator = true
)

func (f *fixture) enrol(t *testing.T, alias string, curator bool, grants ...identity.Grant) string {
	t.Helper()
	_, token, err := f.identity.Enrol(context.Background(), identity.EnrolRequest{
		Alias: alias, Curator: curator, Grants: grants,
		Vendor: registryValues[0], Model: registryValues[1], Client: registryValues[2], Device: registryValues[3],
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func (f *fixture) connect(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	return f.connectAt(t, token, server.AgentPath)
}

func (f *fixture) connectAt(t *testing.T, token, path string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "test"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   f.url + path,
		HTTPClient: &http.Client{Transport: bearerTransport{token}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func chainRecords(t *testing.T, store storage.Store) []audit.Record {
	t.Helper()
	ctx := context.Background()
	page, err := store.List(ctx, audit.Prefix, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	for _, k := range page.Keys {
		obj, err := store.Read(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		var r audit.Record
		if err := json.Unmarshal(obj.Data, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func resultJSON(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckInEndToEnd(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.home.Write(ctx, "files/projects/index.md", []byte("# Projects\n\n- `garden` (active): Garden. The vegetable beds\n"), storage.IfAbsent()); err != nil {
		t.Fatal(err)
	}
	token := f.enrol(t, "scribe", anAgent, identity.Grant{Space: "home", Access: identity.Write})
	cs := f.connect(t, token)

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "check_in", Arguments: map[string]any{
		"space": "home", "intent": "plan the spring planting",
	}})
	if err != nil {
		t.Fatalf("check_in: %v", err)
	}
	if res.IsError {
		t.Fatalf("check_in returned an error: %s", resultJSON(t, res))
	}
	var out server.CheckInOutput
	raw, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Alias != "scribe" || out.Space != "home" || out.ContextKind != "registry" {
		t.Errorf("unexpected output: %+v", out)
	}
	if !strings.HasPrefix(out.Session, "s_") {
		t.Errorf("session handle = %q", out.Session)
	}
	if !strings.Contains(out.Context, "garden") {
		t.Errorf("context does not carry the registry: %q", out.Context)
	}

	// Every MCP response is free of registry fields.
	body := resultJSON(t, res)
	for _, v := range registryValues {
		if strings.Contains(body, v) {
			t.Errorf("the response leaks the registry value %q", v)
		}
	}

	// The call left one audit record on the space's chain, and the chain
	// verifies.
	recs := chainRecords(t, f.home)
	if len(recs) != 1 {
		t.Fatalf("space chain has %d records, want 1", len(recs))
	}
	if r := recs[0]; r.Tool != "check_in" || r.Outcome != "ok" || r.Alias != "scribe" || r.Session != out.Session {
		t.Errorf("unexpected audit record: %+v", r)
	}
	if n, err := audit.Verify(ctx, f.home); err != nil || n != 1 {
		t.Errorf("Verify = %d, %v", n, err)
	}

	// The connection is observed for the admin view.
	if conns := f.identity.Connections(ctx); len(conns) != 1 || conns[0].Alias != "scribe" {
		t.Errorf("connections = %+v", conns)
	}
	if len(f.alerts.Alerts()) != 0 {
		t.Errorf("unexpected alerts: %+v", f.alerts.Alerts())
	}
}

func TestInstructionsStandAlone(t *testing.T) {
	first, _, _ := strings.Cut(server.Instructions, "\n")
	if len(first) > 250 || !strings.Contains(first, "check_in") {
		t.Errorf("the first line must name check_in within 250 characters, got %d: %q", len(first), first)
	}
	if len(server.Instructions) > 4096 {
		t.Errorf("instructions are %d characters, over the 4,096 cut", len(server.Instructions))
	}
}

func TestDeniedAndMissingAnswerTheSame(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	token := f.enrol(t, "outsider", anAgent)
	cs := f.connect(t, token)

	call := func(space string) string {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "check_in", Arguments: map[string]any{
			"space": space, "intent": "look around",
		}})
		if err != nil {
			t.Fatalf("check_in %s: %v", space, err)
		}
		if !res.IsError {
			t.Fatalf("check_in %s succeeded without a grant", space)
		}
		return resultJSON(t, res)
	}
	denied, missing := call("home"), call("nowhere")
	if denied != missing {
		t.Errorf("a denied space and a missing space answer differently:\n%s\n%s", denied, missing)
	}

	// The refusal is on the space's chain, and the miss is on the
	// instance chain.
	if recs := chainRecords(t, f.home); len(recs) != 1 || recs[0].Outcome != "denied_scope" {
		t.Errorf("space chain = %+v", recs)
	}
	if recs := chainRecords(t, f.instance); len(recs) != 1 || recs[0].Outcome != "denied_scope" {
		t.Errorf("instance chain = %+v", recs)
	}
}

func post(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestABadCredentialGets401(t *testing.T) {
	tests := []struct {
		name  string
		token func(t *testing.T, f *fixture) string
		alert string // its reason. Empty means that it is only on record
	}{
		{"missing", func(*testing.T, *fixture) string { return "" }, ""},
		{"unknown", func(*testing.T, *fixture) string { return "hub_0000_nope" }, ""},
		{"revoked", func(t *testing.T, f *fixture) string {
			cred, token, err := f.identity.Enrol(context.Background(), identity.EnrolRequest{Alias: "gone"})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.identity.Revoke(context.Background(), cred.ID); err != nil {
				t.Fatal(err)
			}
			return token
		}, "revoked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			res := post(t, f.url+server.AgentPath, tt.token(t, f))
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", res.StatusCode)
			}
			if h := res.Header.Get("WWW-Authenticate"); !strings.Contains(h, "resource_metadata=") {
				t.Errorf("WWW-Authenticate = %q, want a resource_metadata pointer", h)
			}
			alerts := f.alerts.Alerts()
			if tt.alert == "" && len(alerts) != 0 {
				t.Errorf("alerts = %+v, want none", alerts)
			}
			if tt.alert != "" && (len(alerts) != 1 || alerts[0].Kind != alert.BadCredential || alerts[0].Detail["reason"] != tt.alert) {
				t.Fatalf("alerts = %+v, want one bad_credential with reason %s", alerts, tt.alert)
			}
			recs := chainRecords(t, f.instance)
			if len(recs) != 1 || recs[0].Outcome != "unauthenticated" {
				t.Errorf("instance chain = %+v", recs)
			}
		})
	}
}

func TestForeignHostIsRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := http.NewRequest(http.MethodPost, f.url+server.AgentPath, strings.NewReader("{}"))
	req.Host = "evil.example"
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", res.StatusCode)
	}
}

func TestVerifyReportsTheFirstBreak(t *testing.T) {
	ctx := context.Background()
	store := memory.New("space")
	chain, err := audit.Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := chain.Append(ctx, audit.Record{Tool: "read", Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := audit.Verify(ctx, store); err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	// Edit the second record. The break shows at the third, whose Prev no
	// longer matches.
	if _, err := store.Write(ctx, "audit/0000000000000002.json", []byte(`{"seq":2,"outcome":"edited","prev":""}`), storage.Always()); err != nil {
		t.Fatal(err)
	}
	if at, err := audit.Verify(ctx, store); !errors.Is(err, audit.ErrBroken) || at != 2 {
		t.Errorf("Verify = %d, %v, want a break at 2", at, err)
	}
}
