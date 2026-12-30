package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/admin"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

type sent struct {
	command string
	req     admin.Request
}

type fixture struct {
	page *Page
	srv  *httptest.Server
	got  []sent
	fail error
	name string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{name: "demo"}
	f.srv = httptest.NewUnstartedServer(nil)
	f.page = New(f.srv.Listener.Addr().String(), Options{
		Instance: "demo", Where: "in a test", Address: "https://hub.example.org",
		Send: func(_ context.Context, command string, req admin.Request) (int, *admin.Response, error) {
			f.got = append(f.got, sent{command, req})
			if f.fail != nil {
				return 0, nil, f.fail
			}
			if req.Alias == "refused" {
				return http.StatusUnprocessableEntity, &admin.Response{Error: "the hub says no"}, nil
			}
			result, _ := json.Marshal(admin.Overview{Status: admin.Status{Instance: f.name}})
			return http.StatusOK, &admin.Response{Plan: plan.New(command), Result: result}, nil
		},
	})
	f.srv.Config.Handler = f.page.Handler()
	f.srv.Start()
	t.Cleanup(f.srv.Close)
	return f
}

// open follows the link as a browser does.
func (f *fixture) open(t *testing.T) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(f.page.Link())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	to, err := resp.Location()
	if err != nil {
		t.Fatalf("the link answers %d: %v", resp.StatusCode, err)
	}
	k := resp.Cookies()
	if len(k) != 1 || !k[0].HttpOnly || k[0].SameSite != http.SameSiteStrictMode {
		t.Errorf("the session cookie is %v", k)
	}
	return c, to.Fragment
}

func post(t *testing.T, c *http.Client, address, body string, change func(*http.Request)) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	change(req)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func (f *fixture) proper(token string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", f.srv.URL)
		r.Header.Set(tokenHeader, token)
	}
}

func TestOnlyTheTabThatOpenedTheLinkGetsIn(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/open", "/open?key=", "/open?key=wrong"} {
		resp, err := http.Get(f.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s answers a stranger %d", path, resp.StatusCode)
		}
	}
	link := f.page.Link()
	still := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "rebound.example.com"
	resp, err := still.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("the link opens under another name: %d", resp.StatusCode)
	}
	c, token := f.open(t)
	resp, err = still.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("the link works a second time: %d", resp.StatusCode)
	}

	resp, err = c.Get(f.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(html), token) || strings.Contains(string(html), "://") {
		t.Errorf("the page answers %d, holds the token, or names another site", resp.StatusCode)
	}
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", resp.Header)
	}

	api := f.srv.URL + "/api/overview"
	if status, body := post(t, c, api, `{}`, f.proper(token)); status != http.StatusOK || !strings.Contains(body, `"where":"in a test"`) {
		t.Fatalf("overview = %d %s", status, body)
	}
	n := len(f.got)
	for name, change := range map[string]func(*http.Request){
		"no token":       func(r *http.Request) { r.Header.Del(tokenHeader) },
		"wrong token":    func(r *http.Request) { r.Header.Set(tokenHeader, "wrong") },
		"another origin": func(r *http.Request) { r.Header.Set("Origin", "https://example.com") },
		"another port":   func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:1") },
		"no origin":      func(r *http.Request) { r.Header.Del("Origin") },
		"another host": func(r *http.Request) {
			// The client sends a cookie by host, so it is put back by hand.
			r.Host = "rebound.example.com"
			r.AddCookie(&http.Cookie{Name: cookieName, Value: f.page.session})
		},
		"a plain form": func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		status, _ := post(t, c, api, `{}`, func(r *http.Request) { f.proper(token)(r); change(r) })
		if status != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, status)
		}
	}
	if status, _ := post(t, http.DefaultClient, api, `{}`, f.proper(token)); status != http.StatusForbidden {
		t.Errorf("no cookie: %d, want 403", status)
	}
	if len(f.got) != n {
		t.Errorf("a refused request reached the hub: %v", f.got[n:])
	}
}

// Behind a tunnel the page answers to the tunnel's name and to no other.
func TestThePageBehindATunnel(t *testing.T) {
	opts := newFixture(t).page.opts
	opts.PublicURL = "https://page.example.org"
	p := New("127.0.0.1:1", opts)
	ask := func(method, target string, change func(*http.Request)) *http.Response {
		r := httptest.NewRequest(method, target, strings.NewReader(`{}`))
		change(r)
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, r)
		return w.Result()
	}
	none := func(*http.Request) {}
	link := p.Link()
	if !strings.HasPrefix(link, "https://page.example.org/open?key=") {
		t.Fatalf("link = %s", link)
	}
	if got := ask("GET", strings.Replace(link, "https://page.example.org", "http://127.0.0.1:1", 1), none); got.StatusCode != http.StatusForbidden {
		t.Errorf("the link opens at the local address: %d", got.StatusCode)
	}
	open := ask("GET", link, none)
	if len(open.Cookies()) != 1 || !open.Cookies()[0].Secure {
		t.Fatalf("the cookie is not for https only: %v", open.Cookies())
	}
	to, err := open.Location()
	if err != nil {
		t.Fatal(err)
	}
	for origin, want := range map[string]int{"https://page.example.org": 200, "http://page.example.org": 403, "http://127.0.0.1:1": 403} {
		got := ask("POST", "https://page.example.org/api/overview", func(r *http.Request) {
			r.AddCookie(open.Cookies()[0])
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
			r.Header.Set(tokenHeader, to.Fragment)
		})
		if got.StatusCode != want {
			t.Errorf("origin %s: %d, want %d", origin, got.StatusCode, want)
		}
	}
}

func TestThePageDoesOnlyItsOwnCommands(t *testing.T) {
	f := newFixture(t)
	c, token := f.open(t)
	do := func(action, body string) (int, string) {
		return post(t, c, f.srv.URL+"/api/"+url.PathEscape(action), body, f.proper(token))
	}
	for _, body := range []string{
		`{"command":"purge","request":{}}`, `{"command":"restore","request":{}}`, `{"command":"pause","request":{}}`,
		`{"command":"alert-test","request":{}}`, `{"command":"overview","request":{}}`, `{"command":"","request":{}}`,
		`{"command":"enrol","request":{"alias":"keeper","curator":true}}`,
	} {
		for _, action := range []string{"plan", "do"} {
			if status, _ := do(action, body); status != http.StatusForbidden {
				t.Errorf("%s %s: %d, want 403", action, body, status)
			}
		}
	}
	if status, _ := do("purge", `{}`); status != http.StatusNotFound {
		t.Error("an unknown action was taken")
	}
	if len(f.got) != 0 {
		t.Fatalf("the hub was asked: %v", f.got)
	}

	// The action decides on the dry run, whatever the request says.
	do("plan", `{"command":"revoke","request":{"credential":"x"}}`)
	do("do", `{"command":"revoke","request":{"credential":"x","dry_run":true}}`)
	if len(f.got) != 2 || !f.got[0].req.DryRun || f.got[1].req.DryRun {
		t.Fatalf("sent %+v", f.got)
	}
	if status, body := do("do", `{"command":"enrol","request":{"alias":"refused"}}`); status != http.StatusUnprocessableEntity || !strings.Contains(body, "the hub says no") || strings.Contains(body, "unsure") {
		t.Errorf("a refusal = %d %s", status, body)
	}
	f.fail = errors.New("the line went dead")
	if _, body := do("do", `{"command":"revoke","request":{"credential":"x"}}`); !strings.Contains(body, `"unsure":true`) {
		t.Errorf("a lost answer does not say so: %s", body)
	}
	if _, body := do("plan", `{"command":"revoke","request":{"credential":"x"}}`); strings.Contains(body, "unsure") {
		t.Errorf("a plan changes nothing: %s", body)
	}
	f.fail, f.name = nil, "another"
	if status, body := do("overview", `{}`); status != http.StatusBadGateway || strings.Contains(body, "result") {
		t.Errorf("another hub's answer was shown: %d %s", status, body)
	}
}

func TestThePageClosesWhenUnused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const idle = 600 * time.Millisecond
	f := newFixture(t)
	opts := f.page.opts
	opts.Idle = idle
	p := New(l.Addr().String(), opts)
	f.page, f.srv.URL = p, "http://"+l.Addr().String()
	ended := make(chan time.Time, 1)
	go func() {
		if err := p.Serve(context.Background(), l); err != nil {
			t.Error(err)
		}
		ended <- time.Now()
	}()
	c, token := f.open(t)
	var last time.Time
	for range 4 {
		time.Sleep(idle / 3)
		last = time.Now()
		if status, _ := post(t, c, f.srv.URL+"/api/overview", `{}`, f.proper(token)); status != http.StatusOK {
			t.Fatalf("the page answers %d while in use", status)
		}
	}
	select {
	case at := <-ended:
		if at.Sub(last) < idle {
			t.Errorf("it closed %v after its last use, want %v", at.Sub(last), idle)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the page stays open unused")
	}
}
