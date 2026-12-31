package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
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

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// lines returns the request lines logged so far and clears the log.
func (s *syncBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		if m["msg"] == "request" {
			out = append(out, m)
		}
	}
	s.b.Reset()
	return out
}

type monitored struct {
	*fixture
	hub  *server.Hub
	log  *syncBuffer
	mu   sync.Mutex
	time time.Time
}

func (m *monitored) now() time.Time { m.mu.Lock(); defer m.mu.Unlock(); return m.time }
func (m *monitored) pass(d time.Duration) {
	m.mu.Lock()
	m.time = m.time.Add(d)
	m.mu.Unlock()
}

func (m *monitored) kinds() string {
	var out []string
	for _, a := range m.alerts.Alerts() {
		out = append(out, string(a.Kind))
	}
	return strings.Join(out, " ")
}

func newMonitored(t *testing.T, limits server.Limits, instance storage.Store) *monitored {
	t.Helper()
	m := &monitored{fixture: &fixture{alerts: &alert.Recorder{}, home: memory.New("home")}, log: &syncBuffer{}, time: time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)}
	if instance == nil {
		m.instance = memory.New("instance")
		instance = m.instance
	}
	m.identity = identity.NewRegistry(instance, m.now)
	var err error
	m.hub, err = server.New(context.Background(), server.Options{
		Version: "test", Identity: m.identity, Instance: instance, Spaces: map[string]storage.Store{"home": m.home},
		Alerts: m.alerts, Logger: slog.New(slog.NewJSONHandler(m.log, nil)), Now: m.now, Limits: limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(m.hub.Handler())
	t.Cleanup(ts.Close)
	m.url = ts.URL
	return m
}

func (m *monitored) rpc(t *testing.T, token, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, m.url+server.AgentPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

const (
	hello   = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`
	tools   = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	unknown = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`
	badArgs = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_in","arguments":{"space":7}}}`
	checkIn = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"check_in","arguments":{"space":"home","intent":"private words"}}}`
	denied  = `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read","arguments":{"space":"work","path":"a.md"}}}`
)

func TestEveryRequestLogsOneLine(t *testing.T) {
	m := newMonitored(t, server.Limits{}, nil)
	token := m.enrol(t, "scribe", anAgent, identity.Grant{Access: identity.Write, Space: "home"})
	for _, tt := range []struct{ name, token, body, outcome, field, value string }{
		{"initialize", token, hello, "ok", "method", "initialize"},
		{"tools/list", token, tools, "ok", "method", "tools/list"},
		{"unknown tool", token, unknown, "invalid", "method", "tools/call"},
		{"bad arguments", token, badArgs, "invalid", "method", "tools/call"},
		{"a tool call", token, checkIn, "ok", "tool", "check_in"},
		{"a denied call", token, denied, "denied_scope", "tool", "read"},
		{"no token", "", checkIn, "unauthenticated", "reason", "missing"},
		{"not JSON", token, "{", "invalid", "alias", "scribe"},
	} {
		m.rpc(t, tt.token, tt.body)
		got := m.log.lines(t)
		if len(got) != 1 {
			t.Errorf("%s: %d lines: %v", tt.name, len(got), got)
			continue
		}
		l := got[0]
		if l["outcome"] != tt.outcome || l[tt.field] != tt.value || l["protocol"] != "2025-06-18" || l["request_id"] == "" {
			t.Errorf("%s: %v", tt.name, l)
		}
		if tt.token != "" && l["alias"] != "scribe" {
			t.Errorf("%s: alias %v", tt.name, l["alias"])
		}
		if s, _ := json.Marshal(l); bytes.Contains(s, []byte("private words")) || bytes.Contains(s, []byte(token)) {
			t.Errorf("%s: the log holds content or a token: %s", tt.name, s)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, m.url+"/nowhere?token=secret-in-query", nil)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	req.Host = "evil.example.com"
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	got := m.log.lines(t)
	if len(got) != 2 || got[0]["outcome"] != "not_found" || got[1]["outcome"] != "forbidden" || strings.Contains(got[0]["endpoint"].(string), "secret") {
		t.Errorf("other requests: %v", got)
	}
	// The two calls the SDK turned away are on the audit chain too.
	n := 0
	for _, r := range chainRecords(t, m.instance) {
		if r.Outcome == "invalid" && r.Alias == "scribe" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d invalid calls on the chain, want 2", n)
	}
}

func TestCredentialRateLimit(t *testing.T) {
	m := newMonitored(t, server.Limits{PerCredential: 5}, nil)
	busy := m.enrol(t, "busy", anAgent, identity.Grant{Access: identity.Write, Space: "home"})
	calm := m.enrol(t, "calm", anAgent)
	limited := 0
	for range 20 {
		if resp := m.rpc(t, busy, tools); resp.StatusCode == http.StatusTooManyRequests {
			limited++
			if resp.Header.Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
		}
	}
	if limited != 15 {
		t.Errorf("%d limited, want 15", limited)
	}
	if resp := m.rpc(t, calm, tools); resp.StatusCode != http.StatusOK {
		t.Errorf("another credential: %d", resp.StatusCode)
	}
	if m.kinds() != "rate_spike" || m.alerts.Alerts()[0].Detail["alias"] != "busy" {
		t.Errorf("alerts = %+v", m.alerts.Alerts())
	}
	m.hub.Close(context.Background())
	recs := chainRecords(t, m.instance)
	if len(recs) != 2 || recs[0].Outcome != "rate_limited" || recs[0].Alias != "busy" || !strings.HasPrefix(recs[1].Detail, "14 more") {
		t.Errorf("chain = %+v", recs)
	}

	// The MCP client's session outlives a minute of being refused.
	m.pass(time.Minute)
	cs := m.connect(t, busy)
	var err error
	for range 8 {
		_, err = cs.ListTools(context.Background(), nil)
	}
	if err == nil {
		t.Error("the client was never limited")
	}
	m.pass(time.Minute)
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Errorf("after the minute: %v", err)
	}
}

// A stranger's flood must not become a flood of storage writes, and a client
// whose token ran out still has to get its 401.
func TestFloodOfRefusalsIsCounted(t *testing.T) {
	m := newMonitored(t, server.Limits{PerAddress: 3, RateSpike: 20}, nil)
	for range 30 {
		if resp := m.rpc(t, "", tools); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if n := len(m.log.lines(t)); n != 30 {
		t.Errorf("%d log lines", n)
	}
	m.hub.Close(context.Background())
	m.hub.Close(context.Background())
	recs := chainRecords(t, m.instance)
	if len(recs) != 4 || !strings.HasPrefix(recs[3].Detail, "27 more") {
		t.Errorf("%d records, last %+v", len(recs), recs[len(recs)-1])
	}
	if n := strings.Count(m.kinds(), "rate_spike"); n != 1 {
		t.Errorf("%d rate spikes", n)
	}
	token := m.enrol(t, "scribe", anAgent)
	if resp := m.rpc(t, token, tools); resp.StatusCode != http.StatusOK {
		t.Errorf("a good token in a flood: %d", resp.StatusCode)
	}
}

func TestDenialBurst(t *testing.T) {
	m := newMonitored(t, server.Limits{DenialBurst: 4}, nil)
	token := m.enrol(t, "scribe", anAgent, identity.Grant{Access: identity.Write, Space: "home"})
	for i := range 6 {
		m.rpc(t, token, denied)
		if got, want := m.kinds(), i >= 3; (got == "denial_burst") != want {
			t.Errorf("after %d denials: %q", i+1, got)
		}
	}
	m.pass(10 * time.Minute)
	for range 3 {
		m.rpc(t, token, denied)
	}
	if m.kinds() != "denial_burst" {
		t.Errorf("three later denials: %q", m.kinds())
	}
}

func TestRevokedAlertSaysWhose(t *testing.T) {
	m := newMonitored(t, server.Limits{}, nil)
	cred, token, err := m.identity.Enrol(context.Background(), identity.EnrolRequest{Alias: "gone"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.identity.Revoke(context.Background(), cred.ID); err != nil {
		t.Fatal(err)
	}
	m.rpc(t, token, tools)
	a := m.alerts.Alerts()
	if len(a) != 1 || a[0].Detail["alias"] != "gone" || a[0].Detail["reason"] != "revoked" || a[0].Detail["address"] != "" {
		t.Errorf("alerts = %+v", a)
	}
}

// rival is a store in which another writer adds to the audit chain.
type rival struct {
	storage.Store
	on bool
}

func (r *rival) Write(ctx context.Context, key string, data []byte, c storage.Condition) (storage.VersionToken, error) {
	if r.on && strings.HasPrefix(key, "audit/") {
		_, _ = r.Store.Write(ctx, key, []byte(`{"seq":1,"outcome":"forged"}`), storage.Always())
		return "", errors.New("precondition")
	}
	return r.Store.Write(ctx, key, data, c)
}

func TestTouchedChainRaisesChainBreak(t *testing.T) {
	r := &rival{Store: memory.New("instance")}
	m := newMonitored(t, server.Limits{}, r)
	r.on = true
	m.rpc(t, "", tools)
	m.rpc(t, "", tools)
	if !strings.Contains(m.kinds(), "chain_break") {
		t.Errorf("alerts = %q", m.kinds())
	}
}

func TestAddressBehindAHostsProxy(t *testing.T) {
	for _, behind := range []bool{false, true} {
		log := &syncBuffer{}
		store := memory.New("instance")
		h, err := server.New(t.Context(), server.Options{
			Version: "test", Identity: identity.NewRegistry(store, nil), Instance: store, Spaces: map[string]storage.Store{"home": memory.New("home")},
			Alerts: &alert.Recorder{}, Logger: slog.New(slog.NewJSONHandler(log, nil)), ClientAddressHeader: "Hub-Client-Address", BehindProxy: behind,
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", strings.NewReader("{}"))
		r.RemoteAddr = "10.0.0.1:999"
		r.Header.Set("Hub-Client-Address", "203.0.113.9")
		h.Handler().ServeHTTP(httptest.NewRecorder(), r)
		want := map[bool]string{false: "10.0.0.1", true: "203.0.113.9"}[behind]
		if got := log.b.String(); !strings.Contains(got, `"reason":"missing","address":"`+want+`"`) {
			t.Errorf("behind=%v: %s", behind, got)
		}
		log.lines(t)
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/healthz", nil))
		if w.Code != http.StatusOK || w.Body.String() != "ok\n" || len(log.lines(t)) != 0 {
			t.Errorf("healthz: %d", w.Code)
		}
	}
}

// One failed call is often a brief fault. Three within five minutes are not.
func TestRepeatedStorageFailuresAreCritical(t *testing.T) {
	m := newMonitored(t, server.Limits{}, nil)
	fail := func() alert.Severity {
		m.hub.StorageFailed(context.Background(), "home", errors.New("made-up fault"))
		all := m.alerts.Alerts()
		return alert.NewMessage("demo", all[len(all)-1]).Severity
	}
	for i, step := range []struct {
		wait time.Duration
		want alert.Severity
	}{
		{0, alert.Info}, {4 * time.Minute, alert.Info}, {2 * time.Minute, alert.Info}, // the first is 6 minutes old
		{time.Minute, alert.Critical}, {time.Minute, alert.Critical}, {6 * time.Minute, alert.Info},
	} {
		m.pass(step.wait)
		if got := fail(); got != step.want {
			t.Errorf("failure %d is %s, want %s", i+1, got, step.want)
		}
	}
}
