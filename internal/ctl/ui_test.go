package ctl_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/ctl"
	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
)

// browser is a tab with the owner's page open.
type browser struct {
	t      *testing.T
	client *http.Client
	origin string
	token  string
	// printed is everything hubctl ui wrote, readable once stop returned.
	printed *bytes.Buffer
	stop    func()
}

func (m *machine) openPage(web *http.Client, args ...string) *browser {
	m.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out, w := io.Pipe()
	b := &browser{t: m.t, printed: &bytes.Buffer{}}
	done := make(chan int, 1)
	go func() {
		code := ctl.Main(ctx, append([]string{"ui", "--no-open"}, args...), ctl.Env{
			Stdin: strings.NewReader(""), Stdout: w, Stderr: w, Version: "test",
			Getenv: func(k string) string { return m.env[k] }, HTTP: web,
		})
		_ = w.Close()
		done <- code
	}()
	lines := bufio.NewReader(io.TeeReader(out, b.printed))
	link := ""
	for link == "" {
		line, err := lines.ReadString('\n')
		if err != nil {
			m.t.Fatalf("hubctl ui: %v\n%s", err, b.printed)
		}
		_, link, _ = strings.Cut(strings.TrimSpace(line), "open this link once: ")
	}
	drained := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, lines); close(drained) }()
	stopped := false
	b.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if code := <-done; code != ctl.ExitOK {
			m.t.Errorf("hubctl ui ended with %d", code)
		}
		<-drained
	}
	m.t.Cleanup(b.stop)

	jar, _ := cookiejar.New(nil)
	b.client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := b.client.Get(link)
	if err != nil {
		m.t.Fatal(err)
	}
	_ = resp.Body.Close()
	to, err := resp.Location()
	if err != nil {
		m.t.Fatal(err)
	}
	b.origin, b.token = "http://"+to.Host, to.Fragment
	return b
}

// api sends what the page's script sends.
func (b *browser) api(want int, action, command string, request map[string]any) string {
	b.t.Helper()
	body, err := json.Marshal(map[string]any{"command": command, "request": request})
	if err != nil {
		b.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, b.origin+"/api/"+action, bytes.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", b.origin)
	req.Header.Set("Hub-Page-Token", b.token)
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		b.t.Fatalf("%s %s: %d, want %d: %s", action, command, resp.StatusCode, want, data)
	}
	return string(data)
}

func (b *browser) enrol(request map[string]any) enrolled {
	b.t.Helper()
	var out struct{ Result enrolled }
	if err := json.Unmarshal([]byte(b.api(200, "do", "enrol", request)), &out); err != nil {
		b.t.Fatal(err)
	}
	return out.Result
}

func TestOwnersPage(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	stop := m.start()
	for _, bad := range [][]string{
		{"--listen", "0.0.0.0:0"}, {"--listen", "example.org:80"}, {"--public-url", "http://page.example.org"},
		{"--public-url", "https://page.example.org/x"}, {"--idle", "9h"}, {"--idle", "1s"},
	} {
		m.ctl(ctl.ExitUsage, append([]string{"ui", "--no-open"}, bad...)...)
	}
	b := m.openPage(nil)

	new := map[string]any{"alias": "scribe", "device": "test-laptop", "grants": []map[string]string{{"space": "home", "access": "write"}}}
	contains(t, b.api(200, "plan", "enrol", new), "issue a credential", "write on the whole space home")
	if strings.Contains(m.ctl(ctl.ExitOK, "credentials"), "scribe") {
		t.Fatal("the plan made the entry")
	}
	agent := b.enrol(new)
	if agent.Token == "" || m.status(agent.Token) == http.StatusUnauthorized {
		t.Fatal("the token from the page does not work")
	}
	contains(t, b.api(422, "do", "enrol", new), "alias and device exists")
	id := agent.Credential.ID

	b.api(200, "do", "grant", map[string]any{"credential": id, "grants": []map[string]string{{"space": "home", "path": "projects/tax", "access": "none"}}})
	contains(t, b.api(200, "access", "", map[string]any{"credential": id, "space": "home"}), `"access":"write"`, `"mixed":true`)
	contains(t, b.api(200, "access", "", map[string]any{"credential": id, "space": "home", "path": "projects/tax/2026.md"}), `"access":"none"`)
	contains(t, m.ctl(ctl.ExitOK, "access", "--credential", "scribe", "--space", "home", "--path", "projects/tax/2026.md"), "none on home:projects/tax/2026.md")
	contains(t, m.ctl(ctl.ExitOK, "access", "--credential", "scribe", "--space", "home"), "write on home", "something below it has other access")
	m.ctl(ctl.ExitRefused, "access", "--credential", "scribe", "--space", "nowhere")
	b.api(422, "access", "", map[string]any{"credential": id, "space": "home", "path": "../work"})

	b.api(200, "do", "rename", map[string]any{"credential": "scribe", "alias": "helper"})
	b.api(200, "do", "device", map[string]any{"credential": id, "device": "test-tower"})
	b.api(200, "do", "describe", map[string]any{"space": "work", "description": "Notes for Acme Garden"})
	m.call(agent.Token, "spaces", map[string]any{})
	view := b.api(200, "overview", "", nil)
	contains(t, view, `"alias":"helper"`, `"former":["scribe"]`, `"device":"test-tower"`, "Notes for Acme Garden", `"path":"projects/tax/"`, `"last_seen"`)
	if strings.Contains(view, agent.Token) {
		t.Error("the overview shows a token")
	}
	b.api(200, "do", "revoke", map[string]any{"credential": id})
	if m.status(agent.Token) != http.StatusUnauthorized {
		t.Error("a revoked token still works")
	}

	stop()
	contains(t, b.api(502, "plan", "revoke", map[string]any{"credential": id}), "does not answer")
	b.stop()
	if strings.Contains(b.printed.String(), agent.Token) {
		t.Error("hubctl ui printed the token")
	}
	contains(t, m.ctl(ctl.ExitOK, "verify-log"), "instance: ", "unbroken")
}

// fakeCF stands in for the Cloudflare CLI. Like ssh, it joins what follows
// the -- and gives it to a shell.
const fakeCF = `#!/bin/sh
echo "$CLOUDFLARE_ACCOUNT_ID $*" >> "$FAKE_CF/calls"
shift 3
case "$*" in
"containers applications list") echo '[{"id":"other-app-0001","name":"other"},{"id":"hub-app-000001","name":"context-hub"}]' ;;
"containers applications instances list --application-id hub-app-000001 --state active")
  echo "[{\"id\":\"stopping-0001\",\"status\":{\"state\":\"stopping\"}},{\"id\":\"$(cat "$FAKE_CF/instance")\",\"status\":{\"state\":\"running\"}}]" ;;
"containers ssh $(cat "$FAKE_CF/instance") -- "*)
  shift 4
  echo "Connected."
  shift
  sh -c "'$FAKE_CF/hubctl' $*" ;;
*) echo "no such container" >&2; exit 1 ;;
esac
`

func TestOwnersPageOfAHostedHub(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(m.home, "hubctl"), "../../cmd/hubctl").CombinedOutput(); err != nil {
		t.Fatalf("build hubctl: %v\n%s", err, out)
	}
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(m.home, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("npx", fakeCF, 0o700)
	write("instance", "container-0001", 0o600)
	write("cloudflare.config.ts", "", 0o600)
	t.Setenv("PATH", m.home+":"+os.Getenv("PATH"))
	t.Setenv("FAKE_CF", m.home)
	t.Setenv("HUB_CONFIG", m.dir)

	var asked atomic.Int32
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(front.Close)

	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.ctl(ctl.ExitRefused, "ui", "--cloudflare", m.home)
	m.stdin = "made-up-app-secret"
	m.ctl(ctl.ExitOK, "sign-in", "--public-url", front.URL, "--github-client-id", "gh-app", "--github-user-id", "4242")
	m.ctl(ctl.ExitRefused, "ui", "--cloudflare", m.dir)
	m.start()

	b := m.openPage(front.Client(), "--cloudflare", m.home)
	contains(t, b.api(200, "overview", "", nil), `"where":"hosted at `+front.URL, `"address":"`+front.URL)
	if asked.Load() != 2 {
		t.Errorf("the hub was woken with %d requests, want 2", asked.Load())
	}
	// Nothing the owner types may reach the shell as text.
	nasty := `It's $(touch pwned) "quoted"; touch pwned & ` + "`touch pwned`"
	b.api(200, "do", "describe", map[string]any{"space": "home", "description": nasty})
	var view struct {
		Result struct {
			Spaces []struct{ Name, Description string }
		}
	}
	if err := json.Unmarshal([]byte(b.api(200, "overview", "", nil)), &view); err != nil || view.Result.Spaces[0].Description != nasty {
		t.Errorf("the description arrived as %+v, %v", view.Result, err)
	}
	for _, dir := range []string{".", m.home} {
		if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
			t.Error("a description ran as a command")
		}
	}
	agent := b.enrol(map[string]any{"alias": "scribe", "grants": []map[string]string{{"space": "home", "access": "read"}}})
	if m.status(agent.Token) == http.StatusUnauthorized {
		t.Error("the token from the page does not work")
	}

	// The hub moves to another container. A look finds it, and a change that
	// got no answer is not sent twice.
	write("instance", "container-0002", 0o600)
	write("calls", "", 0o600)
	contains(t, b.api(502, "do", "revoke", map[string]any{"credential": "scribe"}), "no such container", `"unsure":true`)
	calls := func() string {
		data, err := os.ReadFile(filepath.Join(m.home, "calls"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if n := strings.Count(calls(), "containers ssh"); n != 1 {
		t.Errorf("the change was sent %d times:\n%s", n, calls())
	}
	b.api(200, "plan", "revoke", map[string]any{"credential": "scribe"})
	write("instance", "container-0003", 0o600)
	b.api(200, "plan", "revoke", map[string]any{"credential": "scribe"})
	for line := range strings.Lines(calls()) {
		if !strings.HasPrefix(line, fakecloud.Account+" --no -- cf ") {
			t.Errorf("cf was run as %q", line)
		}
	}
	b.stop()
	if strings.Contains(b.printed.String()+calls(), agent.Token) {
		t.Error("the token was printed or put on a command line")
	}
}
