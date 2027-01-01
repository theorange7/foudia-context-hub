package ctl_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/ctl"
	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
)

// logAt is a made-up hour of a hub's log.
func logAt(now time.Time) []string {
	at := func(ago time.Duration) string { return now.Add(-ago).UTC().Format(time.RFC3339Nano) }
	return []string{
		`{"time":"` + at(3*time.Hour) + `","msg":"request","alias":"old-timer","outcome":"ok"}`,
		`{"time":"` + at(40*time.Minute) + `","msg":"request","alias":"scribe","app":"example-client/1.0","method":"tools/list","endpoint":"/mcp","outcome":"ok","status":200}`,
		`{"time":"` + at(39*time.Minute) + `","msg":"request","alias":"scribe","tool":"read","space":"work","outcome":"denied_scope"}`,
		`{"time":"` + at(20*time.Minute) + `","msg":"alert","kind":"bad_credential","detail":{"reason":"revoked","alias":"gone","endpoint":"/mcp"}}`,
		`{"time":"` + at(19*time.Minute) + `","msg":"request_refused","reason":"missing","address":"192.0.2.7\u001b[2J"}`,
		`panic: a line that is no JSON`,
		`{"time":"` + at(18*time.Minute) + `","message":"Container exited"}`,
	}
}

func TestLogsOfAFile(t *testing.T) {
	m := newMachine(t)
	m.ctl(ctl.ExitOK, m.init()...)
	now := time.Now()
	file := filepath.Join(m.home, "hub.log")
	text := strings.Join(logAt(now), "\n")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		args      []string
		want, not []string
	}{
		"the last hour":  {nil, []string{"tools/list", "example-client/1.0", "denied_scope", "alert bad_credential", "192.0.2.7", "panic: a line", "Container exited"}, []string{"old-timer", "\x1b"}},
		"a day":          {[]string{"--since", "24h"}, []string{"old-timer"}, nil},
		"alerts":         {[]string{"--alerts"}, []string{"gone", "revoked"}, []string{"scribe", "192.0.2.7"}},
		"refused":        {[]string{"--refused"}, []string{"denied_scope", "192.0.2.7"}, []string{"tools/list"}},
		"one agent":      {[]string{"--agent", "scribe"}, []string{"tools/list", "read"}, []string{"gone", "192.0.2.7"}},
		"around a time":  {[]string{"--at", now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)}, []string{"gone", "192.0.2.7"}, []string{"scribe"}},
		"around a clock": {[]string{"--at", now.Add(-20 * time.Minute).Format("15:04")}, []string{"gone"}, []string{"scribe"}},
		"nothing":        {[]string{"--agent", "nobody"}, []string{"nothing between"}, nil},
	} {
		out := m.ctl(ctl.ExitOK, append([]string{"logs", "--file", file}, tt.args...)...)
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", name, w, out)
			}
		}
		for _, w := range tt.not {
			if strings.Contains(out, w) {
				t.Errorf("%s: %q in\n%s", name, w, out)
			}
		}
	}
	m.stdin = text
	var lines []map[string]any
	if err := json.Unmarshal([]byte(m.ctl(ctl.ExitOK, "logs", "--file", "-", "--json")), &lines); err != nil || len(lines) != 6 || lines[0]["status"] != 200.0 {
		t.Errorf("JSON = %v, %v", lines, err)
	}
	m.ctl(ctl.ExitUsage, "logs", "--file", file, "--at", "noon")
	m.ctl(ctl.ExitUsage, "logs", "--file", file, "--since", "0s")
	m.ctl(ctl.ExitUsage, "logs", "--file", file, "--cloudflare", m.home)
	m.ctl(ctl.ExitRefused, "logs", "--file", file+"-gone")
}

// fakeLogs answers the two calls that logs makes. Each query gets the next
// page.
const fakeLogs = `#!/bin/sh
shift 3
case "$*" in
"containers applications list") echo '[{"id":"0123456789abcdef0123456789abcdef","name":"context-hub"}]' ;;
"o11y telemetry query --body "*)
  echo "$5" >> "$FAKE_CF/queries"
  cat "$FAKE_CF/page-$(wc -l < "$FAKE_CF/queries" | tr -d ' ')" ;;
*) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func TestLogsOfAHostedHub(t *testing.T) {
	m := newMachine(t)
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(m.home, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	var last map[string]any
	page := func(name string, sources ...string) {
		events := []map[string]any{}
		if last != nil {
			events = append(events, last) // Cloudflare repeats a line where pages meet
		}
		for i, s := range sources {
			var source any = json.RawMessage(s)
			if !json.Valid([]byte(s)) {
				source = s
			}
			events = append(events, map[string]any{"source": source, "timestamp": now.UnixMilli(), "$metadata": map[string]string{"id": fmt.Sprintf("%s-%d", name, i)}})
		}
		last = events[len(events)-1]
		data, err := json.Marshal(map[string]any{"events": map[string]any{"events": events}})
		if err != nil {
			t.Fatal(err)
		}
		write(name, string(data), 0o600)
	}
	full := make([]string, 1000)
	for i := range full {
		full[i] = `{"time":"` + now.UTC().Format(time.RFC3339Nano) + `","msg":"request","alias":"busy","outcome":"ok","$cf":{"colo":"XXX"}}`
	}
	page("page-1", full...)
	page("page-2", logAt(now)...)
	write("npx", fakeLogs, 0o700)
	write("cloudflare.config.ts", "", 0o600)
	t.Setenv("PATH", m.home+":"+os.Getenv("PATH"))
	t.Setenv("FAKE_CF", m.home)

	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.ctl(ctl.ExitRefused, "logs", "--cloudflare", m.home)
	m.stdin = "made-up-app-secret"
	m.ctl(ctl.ExitOK, "sign-in", "--public-url", "https://hub.example.org", "--github-client-id", "gh-app", "--github-user-id", "4242")

	out := m.ctl(ctl.ExitOK, "logs", "--cloudflare", m.home, "--json")
	if n := strings.Count(out, `"busy"`); n != 1000 || strings.Contains(out, "XXX") {
		t.Errorf("%d lines of the first page", n)
	}
	contains(t, out, `"gone"`, "panic: a line")
	queries, err := os.ReadFile(filepath.Join(m.home, "queries"))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(queries), `"value":"01234567-89ab-cdef-0123-456789abcdef"`, `"offset":"page-1-999"`)
}
