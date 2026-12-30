// Package ui serves the owner's page: a small site on this computer's own
// loopback address that manages the agents and spaces of one hub.
//
// It has no power of its own. Each change is an admin command, sent the way
// hubctl sends it.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/admin"
)

//go:embed page
var files embed.FS

// Idle is how long the page stays up without use.
const Idle = 15 * time.Minute

const (
	cookieName  = "hub_page"
	tokenHeader = "Hub-Page-Token"
)

// Send carries one admin command to the hub. It returns the HTTP status and
// body of the hub's answer, or an error when none arrived.
type Send func(ctx context.Context, command string, req admin.Request) (int, *admin.Response, error)

// Options says which hub the page is for.
type Options struct {
	// Instance is the hub's name, and Where says in words where it runs.
	Instance, Where string
	// Address is where clients reach the hub.
	Address string
	Send    Send
	// PublicURL is the https address of a tunnel that ends at the page. The
	// page then answers to that name only. What stands in front of the tunnel
	// has to know the owner: the page itself knows only its link.
	PublicURL string
	// Idle overrides how long the page stays up without use.
	Idle time.Duration
}

// Page is one run of the page. One browser can open it, once.
type Page struct {
	opts   Options
	host   string
	origin string

	// session is in a cookie and token in the tab. A cookie on a loopback
	// address is sent to every port, so it is not enough alone.
	session, token string

	mu   sync.Mutex
	key  string // empty once it was used
	used chan struct{}

	// sending keeps requests to the hub one at a time.
	sending sync.Mutex
}

// New prepares the page for a listener's address, such as 127.0.0.1:50123.
func New(addr string, opts Options) *Page {
	if opts.Idle == 0 {
		opts.Idle = Idle
	}
	origin := "http://" + addr
	if opts.PublicURL != "" {
		origin = strings.TrimRight(opts.PublicURL, "/")
		_, addr, _ = strings.Cut(origin, "://")
	}
	return &Page{
		opts: opts, host: addr, origin: origin,
		session: rand.Text(), token: rand.Text(), key: rand.Text(),
		used: make(chan struct{}, 1),
	}
}

// Link opens the page. It works once.
func (p *Page) Link() string { return p.origin + "/open?key=" + p.key }

// Serve answers on l until ctx ends or the page goes unused.
func (p *Page) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	idle := time.NewTimer(p.opts.Idle)
	defer idle.Stop()
	for {
		select {
		case err := <-failed:
			return err
		case <-p.used:
			idle.Reset(p.opts.Idle)
			continue
		case <-ctx.Done():
		case <-idle.C:
		}
		// A change that is on its way to the hub gets to finish.
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(stop); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return nil
	}
}

// Handler serves the page.
func (p *Page) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /open", p.open)
	for path, file := range map[string][2]string{
		"GET /{$}":     {"index.html", "text/html; charset=utf-8"},
		"GET /app.js":  {"app.js", "text/javascript; charset=utf-8"},
		"GET /app.css": {"app.css", "text/css; charset=utf-8"},
	} {
		// These hold nothing of the hub's, so they ask for no cookie. After a
		// sign-in on another site a browser would not send it yet.
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			data, err := files.ReadFile("page/" + file[0])
			if err != nil {
				http.Error(w, "missing", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", file[1])
			_, _ = w.Write(data)
		})
	}
	mux.HandleFunc("POST /api/{action}", p.api)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		// A site that points its own name at this address sends that name.
		if r.Host != p.host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (p *Page) signedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && same(c.Value, p.session)
}

func (p *Page) open(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	ok := p.key != "" && same(r.URL.Query().Get("key"), p.key)
	if ok {
		p.key = ""
	}
	p.mu.Unlock()
	if !ok {
		http.Error(w, "This link was used already or is wrong. Run hubctl ui again for a new one.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: p.session, Path: "/", HttpOnly: true, Secure: p.opts.PublicURL != "", SameSite: http.SameSiteStrictMode})
	// A fragment stays in the browser. The page moves it out of the address.
	w.Header().Set("Location", "/#"+p.token)
	w.WriteHeader(http.StatusSeeOther)
}

// changes are the commands the page can carry out. The rest stay in hubctl.
var changes = map[string]bool{
	"enrol": true, "rename": true, "device": true, "grant": true, "disconnect": true, "revoke": true, "describe": true,
	"space-use": true, "space-close": true, "space-reopen": true,
}

// call is the body of every request from the page.
type call struct {
	Command string        `json:"command"`
	Request admin.Request `json:"request"`
}

// answer is what the page gets back.
type answer struct {
	Error string `json:"error,omitempty"`
	// Unsure says that a change may have been made all the same.
	Unsure bool `json:"unsure,omitempty"`

	Instance string `json:"instance,omitempty"`
	Where    string `json:"where,omitempty"`
	Address  string `json:"address,omitempty"`

	*admin.Response
}

func reply(w http.ResponseWriter, status int, a answer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(a)
}

func (p *Page) api(w http.ResponseWriter, r *http.Request) {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if !p.signedIn(r) || !same(r.Header.Get(tokenHeader), p.token) || r.Header.Get("Origin") != p.origin || kind != "application/json" {
		reply(w, http.StatusForbidden, answer{Error: "This tab is not signed in. Run hubctl ui again for a new link."})
		return
	}
	select {
	case p.used <- struct{}{}:
	default:
	}
	var in call
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		reply(w, http.StatusBadRequest, answer{Error: "the request does not parse"})
		return
	}
	action := r.PathValue("action")
	switch action {
	case "overview", "access":
		in.Command = action
	case "plan", "do":
		if !changes[in.Command] || in.Request.Curator {
			reply(w, http.StatusForbidden, answer{Error: "This page cannot do that. Use hubctl."})
			return
		}
	default:
		reply(w, http.StatusNotFound, answer{Error: "not found"})
		return
	}
	in.Request.DryRun = action == "plan"

	// A change goes on when the tab is closed half way.
	ctx := context.WithoutCancel(r.Context())
	p.sending.Lock()
	defer p.sending.Unlock()
	status, resp, err := p.opts.Send(ctx, in.Command, in.Request)
	if err != nil {
		reply(w, http.StatusBadGateway, answer{Error: err.Error(), Unsure: action == "do"})
		return
	}
	a := answer{Response: resp, Instance: p.opts.Instance, Where: p.opts.Where, Address: p.opts.Address}
	if status != http.StatusOK {
		reply(w, status, answer{Error: resp.Error})
		return
	}
	if action == "overview" {
		var o admin.Overview
		if err := json.Unmarshal(resp.Result, &o); err != nil || o.Status.Instance != p.opts.Instance {
			reply(w, http.StatusBadGateway, answer{Error: "The hub that answered is not " + p.opts.Instance + "."})
			return
		}
	}
	reply(w, http.StatusOK, a)
}
