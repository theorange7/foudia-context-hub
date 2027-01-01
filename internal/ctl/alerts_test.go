package ctl_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/ctl"
	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
)

// botToken is made up, and put together here so that no scanner takes it for
// a real one.
var botToken = "123456789" + ":" + strings.Repeat("Ab3_", 9)

// telegram is a stand-in for the Bot API.
type telegram struct {
	*httptest.Server
	mu    sync.Mutex
	texts []string
	down  bool
}

func newTelegram(t *testing.T) *telegram {
	tg := &telegram{}
	tg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.mu.Lock()
		defer tg.mu.Unlock()
		if tg.down || !strings.HasPrefix(r.URL.Path, "/bot"+botToken+"/") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"ok":false,"description":"Unauthorized"}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			_, _ = io.WriteString(w, `{"ok":true,"result":[{"message":{"chat":{"id":42,"type":"private","first_name":"Sam"}}}]}`)
			return
		}
		var in struct{ Text string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		tg.texts = append(tg.texts, in.Text)
		_, _ = io.WriteString(w, `{"ok":true,"result":{}}`)
	}))
	t.Cleanup(tg.Close)
	return tg
}

func (tg *telegram) count(part string) int {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	n := 0
	for _, s := range tg.texts {
		if strings.Contains(s, part) {
			n++
		}
	}
	return n
}

func (tg *telegram) set(down bool) { tg.mu.Lock(); tg.down = down; tg.mu.Unlock() }

func TestAlertsReachTheChat(t *testing.T) {
	t.Parallel()
	m, tg := newMachine(t), newTelegram(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")

	before := m.files()
	m.stdin = "not a token"
	m.ctl(ctl.ExitRefused, "alerts", "--api", tg.URL)
	m.stdin = "987654321:" + strings.Repeat("Zz9-", 9)
	m.ctl(ctl.ExitFailed, "alerts", "--api", tg.URL)
	if m.files() != before {
		t.Error("a refused token changed the config")
	}
	m.stdin = botToken + "\n"
	out := m.ctl(ctl.ExitOK, "alerts", "--api", tg.URL)
	contains(t, out, "42", "Sam", "--chat-id")
	// The first step sends nothing anywhere until the owner names a chat.
	stop := m.start()
	contains(t, m.ctl(ctl.ExitRefused, "alert-test"), "no alert channel is set")
	stop()

	m.stdin = ""
	out += m.ctl(ctl.ExitOK, "alerts", "--chat-id", "42")
	if tg.count("now gets alerts") != 1 {
		t.Error("no first message")
	}
	stop = m.start()
	out += m.ctl(ctl.ExitOK, "alert-test")
	for _, k := range alert.AllKinds {
		if tg.count("alert: "+string(k)) != 1 {
			t.Errorf("%s arrived %d times", k, tg.count("alert: "+string(k)))
		}
	}
	tg.set(true)
	out += m.ctl(ctl.ExitFailed, "alert-test", "--kind", "rate_spike")
	tg.set(false)

	// A real one, after the twentieth, and a flood of it. Requests with no
	// token are on record only.
	gone := m.enrol("--alias", "gone", "--grant", "read:home")
	m.ctl(ctl.ExitOK, "revoke", "--credential", "gone")
	for range 25 {
		for _, token := range []string{gone.Token, ""} {
			if code := m.status(token); code != http.StatusUnauthorized {
				t.Fatalf("status = %d", code)
			}
		}
	}
	stop() // the hub delivers what is queued before it exits
	if n := tg.count("reason: revoked"); n != 1 {
		t.Errorf("25 requests with a revoked token sent %d messages", n)
	}
	if n := tg.count("reason: missing"); n != 0 {
		t.Errorf("requests with no token sent %d messages", n)
	}
	if strings.Contains(out, botToken) {
		t.Error("hubctl printed the bot token")
	}

	m.cloud.Overwrite("context-hub-demo-space-home", "audit/0000000000000001.json", []byte(`{"seq":9}`))
	m.ctl(ctl.ExitGap, "verify-log")
	if tg.count("verify-log found a break") != 1 {
		t.Error("verify-log sent no alert")
	}

	m.ctl(ctl.ExitOK, "alerts", "--off")
	b, err := os.ReadFile(filepath.Join(m.dir, "secrets.json"))
	if err != nil || strings.Contains(string(b), botToken) {
		t.Errorf("--off kept the token, %v", err)
	}
}

// A service manager starts a hub that cannot run every 30 seconds. The owner
// hears about it once.
func TestRestartLoopSendsOneAlert(t *testing.T) {
	t.Parallel()
	m, tg := newMachine(t), newTelegram(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.stdin = botToken
	m.ctl(ctl.ExitOK, "alerts", "--api", tg.URL, "--chat-id", "42")
	m.start()
	for range 3 {
		out, err := exec.Command(m.hub, "-config", m.dir).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "live lease") {
			t.Fatalf("a second hub: %v\n%s", err, out)
		}
		if strings.Contains(string(out), botToken) {
			t.Error("the log holds the bot token")
		}
	}
	if n := tg.count("alert: lease_conflict"); n != 1 {
		t.Errorf("three failed starts sent %d alerts", n)
	}
}

func TestAlertsReachTheWebhook(t *testing.T) {
	t.Parallel()
	const key = "made-up-webhook-key"
	var mu sync.Mutex
	var got []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in)
	}))
	t.Cleanup(hook.Close)
	count := func(kind string) (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, m := range got {
			if m["alert"] == kind {
				n++
			}
		}
		return n
	}
	m, tg := newMachine(t), newTelegram(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.stdin = botToken
	m.ctl(ctl.ExitOK, "alerts", "--api", tg.URL, "--chat-id", "42")

	before := m.files()
	m.stdin = key
	m.ctl(ctl.ExitRefused, "alerts", "--webhook-url", "http://hooks.example.com/x")
	m.ctl(ctl.ExitUsage, "alerts", "--webhook-url", hook.URL, "--chat-id", "42")
	m.ctl(ctl.ExitOK, "alerts", "--webhook-url", hook.URL, "--dry-run")
	m.stdin = "Bearer " + key
	m.ctl(ctl.ExitRefused, "alerts", "--webhook-url", hook.URL)
	m.stdin = "another-made-up-key"
	m.ctl(ctl.ExitFailed, "alerts", "--webhook-url", hook.URL)
	if m.files() != before || len(got) != 0 {
		t.Error("a refused webhook changed the config")
	}
	m.stdin = key + "\n"
	out := m.ctl(ctl.ExitOK, "alerts", "--webhook-url", hook.URL)
	secrets := func() string {
		b, err := os.ReadFile(filepath.Join(m.dir, "secrets.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := secrets(); !strings.Contains(s, key) || strings.Contains(s, botToken) {
		t.Error("the webhook did not take Telegram's place")
	}
	// The stored key stays with the address it was given for.
	m.stdin = ""
	m.ctl(ctl.ExitOK, "alerts", "--webhook-url", hook.URL)
	m.ctl(ctl.ExitRefused, "alerts", "--webhook-url", hook.URL+"/other")

	stop := m.start()
	out += m.ctl(ctl.ExitOK, "alert-test")
	stop()
	for _, k := range alert.AllKinds {
		if n := count(string(k)); n != 1 {
			t.Errorf("%s arrived %d times", k, n)
		}
	}
	m.cloud.Overwrite("context-hub-demo-space-home", "audit/0000000000000001.json", []byte(`{"seq":9}`))
	m.ctl(ctl.ExitGap, "verify-log")
	if count("chain_break") != 2 {
		t.Error("verify-log sent no alert")
	}
	if strings.Contains(out, key) {
		t.Error("hubctl printed the key")
	}
	m.ctl(ctl.ExitUsage, "alerts", "--key-on-host")
	m.ctl(ctl.ExitOK, "alerts", "--webhook-url", hook.URL, "--key-on-host")
	if strings.Contains(secrets(), key) {
		t.Error("--key-on-host kept the key")
	}
	m.stdin = key
	m.ctl(ctl.ExitOK, "alerts", "--webhook-url", hook.URL)
	m.ctl(ctl.ExitOK, "alerts", "--off")
	if strings.Contains(secrets(), key) {
		t.Error("--off kept the key")
	}
}
