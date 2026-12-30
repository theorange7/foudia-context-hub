package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

const (
	ownerID  = 4242
	app      = "https://app.example.com/callback"
	verifier = "made-up-verifier-made-up-verifier-made-up-verifier"
)

// brittle is a store that can be told to fail its writes.
type brittle struct {
	storage.Store
	mu   sync.Mutex
	fail bool
}

func (b *brittle) set(fail bool) { b.mu.Lock(); b.fail = fail; b.mu.Unlock() }

func (b *brittle) Write(ctx context.Context, key string, data []byte, c storage.Condition) (storage.VersionToken, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail {
		return "", errors.New("the store is down")
	}
	return b.Store.Write(ctx, key, data, c)
}

type fixture struct {
	t        *testing.T
	hub      *httptest.Server
	srv      *Server
	registry *identity.Registry
	store    *brittle
	browser  *http.Client
	docs     *httptest.Server

	mu     sync.Mutex
	now    time.Time
	events []Event
	noLog  bool
	// userID is the account GitHub names.
	userID int64
	// doc is what the client's own site serves.
	doc     string
	fetches int

	scribe, keeper identity.Credential
}

func (f *fixture) clock() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
func (f *fixture) pass(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fixture) kinds() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.events {
		out = append(out, e.Kind)
	}
	return strings.Join(out, " ")
}

func newFixture(t *testing.T, change ...func(*Options)) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), userID: ownerID, store: &brittle{Store: memory.New("instance")}}
	f.registry = identity.NewRegistry(f.store, f.clock)
	var err error
	if f.scribe, _, err = f.registry.Enrol(ctx, identity.EnrolRequest{Alias: "scribe", SignIn: true, Device: "test-laptop", Vendor: "acme-labs"}); err != nil {
		t.Fatal(err)
	}
	if f.keeper, _, err = f.registry.Enrol(ctx, identity.EnrolRequest{Alias: "keeper", Curator: true, SignIn: true}); err != nil {
		t.Fatal(err)
	}

	github := http.NewServeMux()
	github.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		back, _ := url.Parse(r.FormValue("redirect_uri"))
		back.RawQuery = url.Values{"code": {"gh-" + r.FormValue("code_challenge")}, "state": {r.FormValue("state")}}.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	github.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		_, secret, _ := r.BasicAuth()
		if secret == "" {
			secret = r.FormValue("client_secret")
		}
		if r.FormValue("code") != "gh-"+base64.RawURLEncoding.EncodeToString(sum[:]) || secret != "made-up-secret" {
			http.Error(w, "bad_verification_code", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"access_token": "gh-token", "token_type": "bearer"})
	})
	github.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"id": f.userID, "login": "someone"})
	})
	gh := httptest.NewServer(github)
	t.Cleanup(gh.Close)

	f.docs = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.fetches++
		if r.URL.Path == "/moved.json" {
			http.Redirect(w, r, "/client.json", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, f.doc)
	}))
	t.Cleanup(f.docs.Close)
	docClient := f.docs.Client()
	docClient.CheckRedirect = PublicHTTP().CheckRedirect

	mux := http.NewServeMux()
	f.hub = httptest.NewTLSServer(mux)
	t.Cleanup(f.hub.Close)
	opts := Options{
		Issuer: f.hub.URL, AgentPath: "/mcp", CuratorPath: "/curator/mcp", Credentials: f.registry, Store: f.store,
		Owner: &GitHub{ClientID: "gh-app", ClientSecret: "made-up-secret", UserID: ownerID, API: gh.URL,
			Endpoint: oauth2.Endpoint{AuthURL: gh.URL + "/authorize", TokenURL: gh.URL + "/token"}},
		Clients:   []Client{{ID: "acme-app", Name: "Acme app", RedirectURIs: []string{app, "http://localhost/callback"}}},
		AccessTTL: time.Hour, RefreshTTL: 30 * 24 * time.Hour, CuratorTTL: time.Hour,
		Record: func(_ context.Context, e Event) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.noLog {
				return errors.New("the log is down")
			}
			f.events = append(f.events, e)
			return nil
		},
		Address: func(r *http.Request) string { return "192.0.2.1" }, Now: f.clock, HTTP: docClient, PerMinute: 10000,
	}
	for _, c := range change {
		c(&opts)
	}
	if f.srv, err = New(ctx, opts); err != nil {
		t.Fatal(err)
	}
	f.srv.Mount(mux)
	f.browser = f.newBrowser()
	return f
}

// newBrowser follows redirects until one leaves for a client's own address.
func (f *fixture) newBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	c := *f.hub.Client()
	c.Jar = jar
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "app.example.com" || strings.HasPrefix(r.URL.Path, "/callback") {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &c
}

func query(change map[string]string) url.Values {
	sum := sha256.Sum256([]byte(verifier))
	v := url.Values{
		"client_id": {"acme-app"}, "redirect_uri": {app}, "response_type": {"code"}, "state": {"client-state"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	for k, val := range change {
		if val == "" {
			v.Del(k)
		} else {
			v.Set(k, val)
		}
	}
	return v
}

func body(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// start opens the sign-in and returns the page the owner lands on.
func (f *fixture) start(change map[string]string) (int, string) {
	f.t.Helper()
	resp, err := f.browser.Get(f.hub.URL + AuthorizePath + "?" + query(change).Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, body(resp)
}

var hidden = regexp.MustCompile(`name="(flow|form)" value="([^"]+)"`)

func form(page, credential string) url.Values {
	v := url.Values{"credential": {credential}, "action": {"allow"}}
	for _, m := range hidden.FindAllStringSubmatch(page, -1) {
		v.Set(m[1], m[2])
	}
	return v
}

// pick sends the form and returns what the client's address receives.
func (f *fixture) pick(b *http.Client, v url.Values) (int, url.Values) {
	f.t.Helper()
	resp, err := b.PostForm(f.hub.URL+ChoosePath, v)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = body(resp)
	loc, err := resp.Location()
	if err != nil {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, loc.Query()
}

// code runs a sign-in up to the code.
func (f *fixture) code(change map[string]string, credential string) string {
	f.t.Helper()
	status, page := f.start(change)
	if status != http.StatusOK {
		f.t.Fatalf("the picker answered %d: %s", status, page)
	}
	_, got := f.pick(f.browser, form(page, credential))
	if got.Get("code") == "" || got.Get("state") != "client-state" || got.Get("iss") != f.hub.URL {
		f.t.Fatalf("the client received %v", got)
	}
	return got.Get("code")
}

type answer struct {
	status int
	tokens
	Error string `json:"error"`
}

func (f *fixture) token(v url.Values) answer {
	f.t.Helper()
	resp, err := f.hub.Client().PostForm(f.hub.URL+TokenPath, v)
	if err != nil {
		f.t.Fatal(err)
	}
	a := answer{status: resp.StatusCode}
	if err := json.Unmarshal([]byte(body(resp)), &a); err != nil {
		f.t.Fatal(err)
	}
	return a
}

func redeem(code string, change map[string]string) url.Values {
	v := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"acme-app"}, "redirect_uri": {app}, "code_verifier": {verifier}}
	for k, val := range change {
		v.Set(k, val)
	}
	return v
}

func refresh(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {"acme-app"}}
}

func (f *fixture) signIn() answer {
	f.t.Helper()
	a := f.token(redeem(f.code(nil, f.scribe.ID), nil))
	if a.status != http.StatusOK || a.AccessToken == "" || a.RefreshToken == "" {
		f.t.Fatalf("tokens = %+v", a)
	}
	return a
}

func (f *fixture) works(token string) error {
	_, err := f.srv.Authenticate(token, "/mcp")
	return err
}

func TestSignInAndRefresh(t *testing.T) {
	f := newFixture(t)
	_, page := f.start(nil)
	for _, want := range []string{"Acme app", "app.example.com", "scribe on test-laptop"} {
		if !strings.Contains(page, want) {
			t.Errorf("the picker does not show %q", want)
		}
	}
	for _, leak := range []string{"keeper", "acme-labs", "Already", "already"} {
		if strings.Contains(page, leak) {
			t.Errorf("the picker shows %q", leak)
		}
	}
	a := f.signIn()
	caller, err := f.srv.Authenticate(a.AccessToken, "/mcp")
	if err != nil || caller.Alias != "scribe" || !caller.Expires.Equal(f.clock().Add(time.Hour)) {
		t.Fatalf("caller = %+v, %v", caller, err)
	}
	if _, err := f.srv.Authenticate(a.AccessToken, "/curator/mcp"); !errors.Is(err, ErrWrongEndpoint) {
		t.Errorf("at the curator's endpoint: %v", err)
	}
	if err := f.works(a.RefreshToken); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("a refresh token as an access token: %v", err)
	}
	f.pass(time.Hour)
	if err := f.works(a.AccessToken); !errors.Is(err, identity.ErrExpired) {
		t.Errorf("after an hour: %v", err)
	}
	b := f.token(refresh(a.RefreshToken))
	if b.status != http.StatusOK || f.works(b.AccessToken) != nil {
		t.Fatalf("refresh = %+v", b)
	}
	// A client that still holds the old token hears that it expired.
	if err := f.works(a.AccessToken); !errors.Is(err, identity.ErrExpired) {
		t.Errorf("the old token after a refresh: %v", err)
	}
	if got := f.kinds(); got != "signin" {
		t.Errorf("events = %q", got)
	}

	// Another hub on the same store knows the sign-in, and the store holds
	// no token.
	again, err := New(context.Background(), f.srv.opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Authenticate(b.AccessToken, "/mcp"); err != nil {
		t.Errorf("after a restart: %v", err)
	}
	keys, _ := f.store.List(context.Background(), "oauth/", "", 100)
	for _, k := range keys.Keys {
		obj, _ := f.store.Read(context.Background(), k)
		for _, tok := range []string{a.AccessToken, a.RefreshToken, b.AccessToken, b.RefreshToken, "gh-token"} {
			if strings.Contains(string(obj.Data), tok) {
				t.Errorf("%s holds a token", k)
			}
		}
	}
}

func TestCuratorSignIn(t *testing.T) {
	f := newFixture(t)
	resource := f.hub.URL + "/curator/mcp"
	_, page := f.start(map[string]string{"resource": resource})
	if strings.Contains(page, "scribe") || !strings.Contains(page, "keeper") || !strings.Contains(page, "full access to every space for 1 hour.") {
		t.Fatalf("the curator's picker: %s", page)
	}
	// The agents' picker does not take the curator's credential.
	_, agents := f.start(nil)
	if status, got := f.pick(f.browser, form(agents, f.keeper.ID)); status != http.StatusBadRequest || got != nil {
		t.Errorf("the curator through the agents' picker: %d %v", status, got)
	}
	a := f.token(redeem(f.code(map[string]string{"resource": resource}, f.keeper.ID), map[string]string{"resource": resource}))
	if a.status != http.StatusOK || a.RefreshToken != "" || a.ExpiresIn != 3600 {
		t.Fatalf("curator tokens = %+v, want no refresh token", a)
	}
	if _, err := f.srv.Authenticate(a.AccessToken, "/curator/mcp"); err != nil {
		t.Error(err)
	}
	if err := f.works(a.AccessToken); !errors.Is(err, ErrWrongEndpoint) {
		t.Errorf("at the agents' endpoint: %v", err)
	}
	f.pass(time.Hour)
	if _, err := f.srv.Authenticate(a.AccessToken, "/curator/mcp"); !errors.Is(err, identity.ErrExpired) {
		t.Errorf("after an hour: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if last := f.events[len(f.events)-1]; last.Kind != "signin" || !last.Curator || last.Alias != "keeper" {
		t.Errorf("event = %+v", last)
	}
}

// Each of these stops at a page. None may send the browser to the address
// the request named.
func TestAuthorizeRefusals(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]map[string]string{
		"unknown client":       {"client_id": "stranger"},
		"other redirect":       {"redirect_uri": "https://evil.example.com/callback"},
		"redirect, more path":  {"redirect_uri": app + "/more"},
		"http redirect":        {"redirect_uri": "http://app.example.com/callback"},
		"script redirect":      {"redirect_uri": "javascript:alert(1)"},
		"odd host":             {"client_id": f.docs.URL + "/client.json", "redirect_uri": "https://a;script-src/callback"},
		"no PKCE":              {"code_challenge": ""},
		"plain PKCE":           {"code_challenge_method": "plain"},
		"no PKCE method":       {"code_challenge_method": ""},
		"token response":       {"response_type": "token"},
		"another site":         {"resource": "https://other.example.com/mcp"},
		"another path":         {"resource": f.hub.URL + "/admin"},
		"client with no path":  {"client_id": "https://client.example.com"},
		"client on plain http": {"client_id": "http://client.example.com/client.json"},
	} {
		if status, page := f.start(change); status != http.StatusBadRequest || !strings.Contains(page, "The sign-in stopped") {
			t.Errorf("%s: %d", name, status)
		}
	}
	resp, _ := f.browser.Get(f.hub.URL + AuthorizePath + "?" + query(nil).Encode() + "&client_id=acme-app")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a parameter sent twice: %d", resp.StatusCode)
	}
	// A loopback client may use any port, and only the port may differ.
	if status, _ := f.start(map[string]string{"redirect_uri": "http://localhost:51234/callback"}); status != http.StatusOK {
		t.Errorf("a loopback port: %d", status)
	}
	if status, _ := f.start(map[string]string{"redirect_uri": "http://localhost:51234/other"}); status != http.StatusBadRequest {
		t.Errorf("a loopback path: %d", status)
	}
	if f.kinds() != "" || f.fetches != 0 {
		t.Errorf("events %q and %d fetches before anyone signed in", f.kinds(), f.fetches)
	}
}

func TestAnotherAccountIsRefused(t *testing.T) {
	f := newFixture(t)
	for _, id := range []int64{ownerID + 1, 0} {
		f.mu.Lock()
		f.userID = id
		f.mu.Unlock()
		// A document client shows that nothing is fetched for a stranger.
		if status, page := f.start(map[string]string{"client_id": f.docs.URL + "/client.json"}); status < 400 || strings.Contains(page, "scribe") {
			t.Errorf("account %d: %d %s", id, status, page)
		}
	}
	if f.kinds() != "signin_rejected signin_rejected" || f.fetches != 0 {
		t.Errorf("events %q, fetches %d", f.kinds(), f.fetches)
	}
	if err := (&GitHub{ClientID: "gh-app"}).Finish(context.Background(), "x", "y", "z"); err == nil {
		t.Error("an unset owner passed")
	}
}

func TestPickerHeaders(t *testing.T) {
	f := newFixture(t)
	resp, err := f.browser.Get(f.hub.URL + AuthorizePath + "?" + query(nil).Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = body(resp)
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("policy = %q", csp)
	}
	// A real browser stopped at the picker when the client's return page
	// redirected again.
	if strings.Contains(csp, "form-action") {
		t.Error("form-action blocks a client that redirects onwards")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers = %v", resp.Header)
	}
}

func TestPickerBelongsToOneBrowser(t *testing.T) {
	f := newFixture(t)
	_, page := f.start(nil)
	v := form(page, f.scribe.ID)
	if status, got := f.pick(f.newBrowser(), v); status != http.StatusBadRequest || got != nil {
		t.Errorf("another browser: %d %v", status, got)
	}
	resp, _ := f.newBrowser().Get(f.hub.URL + ChoosePath + "?flow=" + v.Get("flow"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("another browser reads the picker: %d", resp.StatusCode)
	}
	forged := form(page, f.scribe.ID)
	forged.Set("form", "guess")
	if status, got := f.pick(f.browser, forged); status != http.StatusBadRequest || got != nil {
		t.Errorf("a forged form: %d %v", status, got)
	}
	deny := form(page, f.scribe.ID)
	deny.Set("action", "deny")
	if _, got := f.pick(f.browser, deny); got.Get("error") != "access_denied" || got.Get("code") != "" || got.Get("iss") == "" {
		t.Errorf("refuse: %v", got)
	}
	if status, _ := f.pick(f.browser, v); status != http.StatusBadRequest {
		t.Errorf("the form worked twice: %d", status)
	}
	// GitHub's answer has to come back to the browser that asked.
	stop := *f.browser
	stop.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, _ = stop.Get(f.hub.URL + AuthorizePath + "?" + query(nil).Encode())
	resp, _ = stop.Get(resp.Header.Get("Location"))
	resp, _ = f.newBrowser().Get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GitHub's answer in another browser: %d", resp.StatusCode)
	}
	_, page = f.start(nil)
	f.pass(flowTTL)
	if status, _ := f.pick(f.browser, form(page, f.scribe.ID)); status != http.StatusBadRequest {
		t.Errorf("an old picker: %d", status)
	}
}

func TestCodeRules(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]map[string]string{
		"wrong verifier": {"code_verifier": strings.Repeat("x", 43)},
		"no verifier":    {"code_verifier": ""},
		"other client":   {"client_id": "stranger"},
		"other redirect": {"redirect_uri": "http://localhost/callback"},
		"other resource": {"resource": f.hub.URL + "/curator/mcp"},
	} {
		c := f.code(nil, f.scribe.ID)
		if a := f.token(redeem(c, change)); a.status != http.StatusBadRequest || a.AccessToken != "" {
			t.Errorf("%s: %+v", name, a)
		}
		if a := f.token(redeem(c, nil)); a.Error != "invalid_grant" {
			t.Errorf("%s: the code outlived a failed try: %+v", name, a)
		}
	}
	c := f.code(nil, f.scribe.ID)
	f.pass(codeTTL)
	if a := f.token(redeem(c, nil)); a.Error != "invalid_grant" {
		t.Errorf("an old code: %+v", a)
	}
	c = f.code(nil, f.scribe.ID)
	a := f.token(redeem(c, nil))
	if again := f.token(redeem(c, nil)); again.Error != "invalid_grant" {
		t.Errorf("a code twice: %+v", again)
	}
	if err := f.works(a.AccessToken); !errors.Is(err, identity.ErrRevoked) {
		t.Errorf("tokens from a copied code: %v", err)
	}
	c = f.code(nil, f.scribe.ID)
	if err := f.registry.Revoke(context.Background(), f.scribe.ID); err != nil {
		t.Fatal(err)
	}
	if a := f.token(redeem(c, nil)); a.Error != "invalid_grant" {
		t.Errorf("a code for a revoked credential: %+v", a)
	}
}

func TestRefreshReuse(t *testing.T) {
	f := newFixture(t)
	a := f.signIn()
	// Two refreshes at once, or a retry after a lost reply, agree.
	var wg sync.WaitGroup
	got := make([]answer, 4)
	for i := range got {
		wg.Go(func() { got[i] = f.token(refresh(a.RefreshToken)) })
	}
	wg.Wait()
	for _, g := range got {
		if g.status != http.StatusOK || g.tokens != got[0].tokens {
			t.Fatalf("parallel refreshes differ: %+v and %+v", g, got[0])
		}
	}
	other := refresh(a.RefreshToken)
	other.Set("client_id", "stranger")
	if g := f.token(other); g.Error != "invalid_grant" {
		t.Errorf("another client: %+v", g)
	}
	id, _ := splitToken(refreshKind, a.RefreshToken)
	if g := f.token(refresh(refreshKind + "_" + id + "_guess")); g.Error != "invalid_grant" || f.works(got[0].AccessToken) != nil {
		t.Errorf("a guess ended the sign-in: %+v", g)
	}
	f.pass(retryWindow)
	if g := f.token(refresh(a.RefreshToken)); g.Error != "invalid_grant" {
		t.Errorf("a used token, later: %+v", g)
	}
	if err := f.works(got[0].AccessToken); !errors.Is(err, identity.ErrRevoked) {
		t.Errorf("the sign-in outlived the reuse: %v", err)
	}
	if g := f.token(refresh(got[0].RefreshToken)); g.Error != "invalid_grant" {
		t.Errorf("the newest refresh token after reuse: %+v", g)
	}
	if f.kinds() != "signin refresh_reused" {
		t.Errorf("events = %q", f.kinds())
	}
}

// restart puts a new server over the same store behind the hub's address.
func (f *fixture) restart() {
	f.t.Helper()
	srv, err := New(context.Background(), f.srv.opts)
	if err != nil {
		f.t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv.Mount(mux)
	f.srv, f.hub.Config.Handler = srv, mux
}

// rotate refreshes n times in a row and returns the last answer.
func (f *fixture) rotate(token string, n int) answer {
	f.t.Helper()
	var a answer
	for i := range n {
		if a = f.token(refresh(token)); a.status != http.StatusOK {
			f.t.Fatalf("refresh %d: %+v", i+1, a)
		}
		token = a.RefreshToken
	}
	return a
}

// stored returns the record of a refresh token's sign-in.
func (f *fixture) stored(token string) []byte {
	f.t.Helper()
	id, _ := splitToken(refreshKind, token)
	obj, err := f.store.Read(context.Background(), bindingPrefix+id+".json")
	if err != nil {
		f.t.Fatal(err)
	}
	return obj.Data
}

// ends checks that a used token ends the sign-in that access belongs to.
func (f *fixture) ends(used, access string) {
	f.t.Helper()
	before := f.kinds()
	if err := f.works(access); err != nil {
		f.t.Fatalf("the sign-in was over already: %v", err)
	}
	if g := f.token(refresh(used)); g.Error != "invalid_grant" || g.AccessToken != "" {
		f.t.Errorf("a used token: %+v", g)
	}
	if err := f.works(access); !errors.Is(err, identity.ErrRevoked) {
		f.t.Errorf("the sign-in outlived the reuse: %v", err)
	}
	if got := strings.TrimSpace(strings.TrimPrefix(f.kinds(), before)); got != "refresh_reused" {
		f.t.Errorf("new events = %q", got)
	}
}

// signed adds the mark a hub with this key would add.
func signed(key, body string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func TestReuseAfterManyRefreshes(t *testing.T) {
	const many = 130
	t.Run("the first token", func(t *testing.T) {
		f := newFixture(t)
		a := f.signIn()
		last := f.rotate(a.RefreshToken, many)
		f.pass(retryWindow)
		f.ends(a.RefreshToken, last.AccessToken)
	})
	t.Run("a token from the middle", func(t *testing.T) {
		f := newFixture(t)
		mid := f.rotate(f.signIn().RefreshToken, 10)
		last := f.rotate(mid.RefreshToken, many)
		f.pass(retryWindow)
		f.ends(mid.RefreshToken, last.AccessToken)
	})
	t.Run("once an hour, with restarts", func(t *testing.T) {
		f := newFixture(t)
		a := f.signIn()
		last := a
		for i := range many {
			f.pass(time.Hour)
			last = f.rotate(last.RefreshToken, 1)
			if i%50 == 0 {
				f.restart()
			}
		}
		if got := f.kinds(); got != "signin" {
			t.Fatalf("a client that refreshes once an hour: %q", got)
		}
		f.restart()
		f.ends(a.RefreshToken, last.AccessToken)
	})
}

// The rest of the request may be wrong. A used token still ends the sign-in,
// and the sender hears what it would have heard about the rest.
func TestReuseWithAWrongRequest(t *testing.T) {
	for name, c := range map[string]struct{ field, value, want string }{
		"another client":        {"client_id", "stranger", "invalid_grant"},
		"no client":             {"client_id", "", "invalid_client"},
		"the curator's address": {"resource", "/curator/mcp", "invalid_target"},
		"another site":          {"resource", "https://other.example.com/mcp", "invalid_target"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			wrong := func(token string) url.Values {
				v, value := refresh(token), c.value
				if strings.HasPrefix(value, "/") {
					value = f.hub.URL + value
				}
				v.Set(c.field, value)
				return v
			}
			refused := func(what, token string) {
				t.Helper()
				if g := f.token(wrong(token)); g.Error != c.want || g.AccessToken != "" || g.RefreshToken != "" {
					t.Errorf("%s: %+v, want %s", what, g, c.want)
				}
			}
			a := f.signIn()
			id, _ := splitToken(refreshKind, a.RefreshToken)
			refused("the current token", a.RefreshToken)
			b := f.rotate(a.RefreshToken, 1)
			refused("a token used just now", a.RefreshToken)
			if again := f.token(refresh(a.RefreshToken)); again.tokens != b.tokens {
				t.Errorf("the client's own retry: %+v, want %+v", again, b)
			}
			f.pass(retryWindow)
			refused("a made-up token", refreshKind+"_"+id+"_"+random()+"."+random())
			refused("the current token, later", b.RefreshToken)
			if err := f.works(b.AccessToken); err != nil || f.kinds() != "signin" {
				t.Fatalf("before the used token: %v, events %q", err, f.kinds())
			}
			refused("a used token", a.RefreshToken)
			if err := f.works(b.AccessToken); !errors.Is(err, identity.ErrRevoked) {
				t.Errorf("the sign-in outlived the reuse: %v", err)
			}
			if got := f.kinds(); got != "signin refresh_reused" {
				t.Errorf("events = %q", got)
			}
		})
	}
}

func TestStoredSignInStaysSmall(t *testing.T) {
	f := newFixture(t)
	a := f.rotate(f.signIn().RefreshToken, maxAccess+1)
	before := len(f.stored(a.RefreshToken))
	a = f.rotate(a.RefreshToken, 200)
	if after := len(f.stored(a.RefreshToken)); after != before {
		t.Errorf("200 refreshes took the record from %d to %d bytes", before, after)
	}
}

func TestMadeUpTokenDoesNotEndASignIn(t *testing.T) {
	f := newFixture(t)
	first, other := f.signIn(), f.signIn()
	last := f.rotate(first.RefreshToken, 3)
	f.pass(retryWindow)
	id, _ := splitToken(refreshKind, first.RefreshToken)
	otherID, _ := splitToken(refreshKind, other.RefreshToken)
	name := refreshKind + "_" + id + "_"
	for what, token := range map[string]string{
		"nothing":            name,
		"a dot":              name + ".",
		"a guess":            name + random(),
		"a guess with a dot": name + random() + "." + random(),
		"an empty key":       signed("", name+random()),
		"one byte more":      first.RefreshToken + "A",
		"one byte less":      first.RefreshToken[:len(first.RefreshToken)-1],
		"another sign-in's":  strings.Replace(other.RefreshToken, otherID, id, 1),
		"an access token's":  strings.Replace(first.AccessToken, accessKind, refreshKind, 1),
	} {
		if g := f.token(refresh(token)); g.Error != "invalid_grant" {
			t.Errorf("%s: %+v", what, g)
		}
		if err := f.works(last.AccessToken); err != nil {
			t.Fatalf("%s ended the sign-in: %v", what, err)
		}
	}
	if got := f.kinds(); got != "signin signin" {
		t.Errorf("events = %q", got)
	}

	// Somebody who can read the store can pass a token off as a used one,
	// and still gets no tokens for it.
	var rec struct{ Key string }
	if err := json.Unmarshal(f.stored(first.RefreshToken), &rec); err != nil || rec.Key == "" {
		t.Fatalf("key = %q, %v", rec.Key, err)
	}
	f.ends(signed(rec.Key, name+random()), last.AccessToken)
}

// An earlier hub stored a list of used tokens and no key.
func TestSignInFromAnEarlierHub(t *testing.T) {
	const id = "0123456789abcdef"
	old := func(i int) string { return fmt.Sprintf("%s_%s_made-up-%d", refreshKind, id, i) }
	access := accessKind + "_" + id + "_made-up"
	setup := func(t *testing.T) *fixture {
		f := newFixture(t)
		var spent []string
		for i := range 50 {
			spent = append(spent, hash(old(i)))
		}
		list, _ := json.Marshal(spent)
		rec := fmt.Sprintf(`{"id":%q,"credential":%q,"client_id":"acme-app","client_name":"Acme app","endpoint":"/mcp",`+
			`"issued":"2026-01-01T00:00:00Z","expires":"2026-01-31T00:00:00Z","refresh":%q,"spent":%s,`+
			`"access":[{"hash":%q,"expires":"2026-01-02T04:00:00Z"}]}`, id, f.scribe.ID, hash(old(50)), list, hash(access))
		if _, err := f.store.Write(context.Background(), bindingPrefix+id+".json", []byte(rec), storage.Always()); err != nil {
			t.Fatal(err)
		}
		f.restart()
		return f
	}
	for name, used := range map[string]int{"the oldest it listed": 0, "the newest it listed": 49, "the last it issued": 50} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			last := f.rotate(old(50), 130)
			f.pass(retryWindow)
			f.restart()
			f.ends(old(used), last.AccessToken)
		})
	}
	t.Run("the first issued here", func(t *testing.T) {
		f := setup(t)
		first := f.rotate(old(50), 1)
		last := f.rotate(first.RefreshToken, 130)
		f.pass(retryWindow)
		f.ends(first.RefreshToken, last.AccessToken)
	})
	t.Run("before any refresh here", func(t *testing.T) {
		f := setup(t)
		for _, token := range []string{old(99), signed("", old(99))} {
			if g := f.token(refresh(token)); g.Error != "invalid_grant" {
				t.Errorf("a made-up token: %+v", g)
			}
		}
		f.ends(old(0), access)
	})
}

// The owner sees which apps are connected, is warned before two share one
// credential, and can end one without touching the other.
func TestAppsShareAndDisconnect(t *testing.T) {
	other := map[string]string{"client_id": "other-app", "redirect_uri": app + "/other"}
	f := newFixture(t, func(o *Options) {
		o.Clients = append(o.Clients, Client{ID: "other-app", Name: "Other <b>app", RedirectURIs: []string{app + "/other"}})
	})
	ctx := context.Background()
	first := f.signIn()
	f.pass(time.Minute)
	if _, page := f.start(nil); !strings.Contains(page, "This app is already connected") || strings.Contains(page, "Already in use") {
		t.Errorf("the same app again: %s", page)
	}
	_, page := f.start(other)
	if !strings.Contains(page, "Already in use by Acme app") || strings.Contains(page, "This app is already connected") {
		t.Errorf("another app: %s", page)
	}
	second := f.token(redeem(f.code(other, f.scribe.ID), other))
	if second.status != http.StatusOK {
		t.Fatalf("the second app: %+v", second)
	}
	if _, page := f.start(nil); !strings.Contains(page, "Already in use by Other &lt;b&gt;app") {
		t.Errorf("the name of the other app is not shown as text: %s", page)
	}
	f.pass(time.Minute)
	if second = f.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second.RefreshToken}, "client_id": {"other-app"}}); second.status != http.StatusOK {
		t.Fatalf("refresh: %+v", second)
	}
	apps := f.srv.Apps()
	if len(apps) != 2 || apps[0].Name != "Acme app" || apps[0].Credential != f.scribe.ID || !apps[1].Refreshed.Equal(apps[1].Since.Add(time.Minute)) {
		t.Fatalf("apps = %+v", apps)
	}

	// With the store down the end holds in memory, and stays listed so that
	// it can be asked for again.
	f.store.set(true)
	if err := f.srv.Disconnect(ctx, apps[0].ID); err == nil {
		t.Error("a disconnect that was not saved reports no error")
	}
	if err := f.works(first.AccessToken); !errors.Is(err, identity.ErrRevoked) {
		t.Errorf("the app after a disconnect: %v", err)
	}
	f.store.set(false)
	if got := f.srv.Apps(); len(got) != 2 {
		t.Errorf("an unsaved end is not listed: %+v", got)
	}
	if err := f.srv.Disconnect(ctx, apps[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Disconnect(ctx, apps[0].ID); !errors.Is(err, ErrNoApp) {
		t.Errorf("a second disconnect: %v", err)
	}
	if g := f.token(refresh(first.RefreshToken)); g.Error != "invalid_grant" {
		t.Errorf("refresh after a disconnect: %+v", g)
	}
	if err := f.works(second.AccessToken); err != nil {
		t.Errorf("the other app stopped working: %v", err)
	}
	again, err := New(ctx, f.srv.opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Apps(); len(got) != 1 || got[0].Client != "other-app" {
		t.Errorf("after a restart, apps = %+v", got)
	}
	if err := f.registry.Revoke(ctx, f.scribe.ID); err != nil {
		t.Fatal(err)
	}
	if got := f.srv.Apps(); len(got) != 0 {
		t.Errorf("a revoked credential still lists apps: %+v", got)
	}
}

func TestRevokeStopsASignIn(t *testing.T) {
	f := newFixture(t)
	a := f.signIn()
	if err := f.registry.Revoke(context.Background(), f.scribe.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.works(a.AccessToken); !errors.Is(err, identity.ErrRevoked) {
		t.Errorf("access after revoke: %v", err)
	}
	if g := f.token(refresh(a.RefreshToken)); g.Error != "invalid_grant" {
		t.Errorf("refresh after revoke: %+v", g)
	}
}

// A client drops its tokens on invalid_grant, so a failure of the hub's own
// has to read as one.
func TestStorageFailureKeepsTheSignIn(t *testing.T) {
	f := newFixture(t)
	a := f.signIn()
	f.store.set(true)
	if g := f.token(refresh(a.RefreshToken)); g.status != http.StatusServiceUnavailable || g.Error == "invalid_grant" {
		t.Errorf("refresh with the store down: %+v", g)
	}
	f.store.set(false)
	if g := f.token(refresh(a.RefreshToken)); g.status != http.StatusOK {
		t.Errorf("the retry: %+v", g)
	}
	c := f.code(nil, f.scribe.ID)
	f.mu.Lock()
	f.noLog = true
	f.mu.Unlock()
	if g := f.token(redeem(c, nil)); g.status != http.StatusServiceUnavailable || g.AccessToken != "" {
		t.Errorf("a sign-in that cannot be recorded: %+v", g)
	}
}

func TestDocumentClient(t *testing.T) {
	f := newFixture(t)
	id := f.docs.URL + "/client.json"
	serve := func(doc string) {
		f.mu.Lock()
		f.doc = doc
		f.mu.Unlock()
	}
	good := `{"client_id":"` + id + `","client_name":"Doc app","redirect_uris":["http://127.0.0.1/callback"],"grant_types":["authorization_code","urn:example:other"],"token_endpoint_auth_method":"none"}`
	use := map[string]string{"client_id": id, "redirect_uri": "http://127.0.0.1:4000/callback"}
	for name, doc := range map[string]string{
		"another ID":     strings.Replace(good, id, id+"x", 1),
		"no name":        strings.Replace(good, "Doc app", "", 1),
		"a secret":       strings.Replace(good, `"none"`, `"client_secret_post"`, 1),
		"other redirect": strings.Replace(good, "/callback", "/elsewhere", 1),
		"bad redirect":   strings.Replace(good, "http://127.0.0.1/callback", "http://app.example.com/", 1),
		"not JSON":       "<html>",
		"too large":      good + strings.Repeat(" ", maxDocument),
	} {
		serve(doc)
		if status, page := f.start(use); status != http.StatusBadRequest || strings.Contains(page, "scribe") {
			t.Errorf("%s: %d", name, status)
		}
	}
	serve(good)
	if status, _ := f.start(map[string]string{"client_id": f.docs.URL + "/moved.json", "redirect_uri": use["redirect_uri"]}); status != http.StatusBadRequest {
		t.Errorf("a document behind a redirect: %d", status)
	}
	before := strings.Count(f.kinds(), "client_registered")
	for range 2 {
		status, page := f.start(use)
		if status != http.StatusOK || !strings.Contains(page, "program on your own computer") || !strings.Contains(page, id) {
			t.Fatalf("a good document: %d %s", status, page)
		}
	}
	if n := strings.Count(f.kinds(), "client_registered") - before; before != 0 || n != 1 {
		t.Errorf("%d and %d registration events, want none and then one", before, n)
	}
}

func TestPublicHTTPStaysPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.215.14": true, "2606:2800:21f:cb07::1": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.100.100.100": false, "0.0.0.0": false, "224.0.0.1": false, "::1": false, "fe80::1": false, "fd00::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false,
	} {
		if got := publicAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddress(%s) = %v", addr, got)
		}
	}
	// A name that resolves to this computer is stopped at the connection.
	f := newFixture(t)
	for _, u := range []string{f.docs.URL + "/client.json", strings.Replace(f.docs.URL, "127.0.0.1", "localhost", 1) + "/client.json"} {
		if _, err := fetchDocument(context.Background(), PublicHTTP(), u); err == nil || !strings.Contains(err.Error(), "not on the public internet") {
			t.Errorf("%s: %v", u, err)
		}
	}
	if f.fetches != 0 {
		t.Error("the local server was reached")
	}
}

func TestDynamicRegistration(t *testing.T) {
	post := func(f *fixture, doc string) (int, map[string]any) {
		resp, err := f.hub.Client().Post(f.hub.URL+RegisterPath, "application/json", strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		_ = json.Unmarshal([]byte(body(resp)), &out)
		return resp.StatusCode, out
	}
	const good = `{"client_name":"Self app","redirect_uris":["https://app.example.com/callback"],"token_endpoint_auth_method":"client_secret_basic"}`
	if status, _ := post(newFixture(t), good); status != http.StatusNotFound {
		t.Errorf("registration while it is off: %d", status)
	}
	f := newFixture(t, func(o *Options) { o.AllowRegistration = true })
	if status, _ := post(f, `{"redirect_uris":["http://app.example.com/"]}`); status != http.StatusBadRequest {
		t.Errorf("a bad redirect: %d", status)
	}
	status, got := post(f, good)
	id, _ := got["client_id"].(string)
	if status != http.StatusCreated || id == "" || got["token_endpoint_auth_method"] != "none" || got["client_secret"] != nil {
		t.Fatalf("registered: %d %v", status, got)
	}
	if _, page := f.start(map[string]string{"client_id": id}); !strings.Contains(page, "registered itself") {
		t.Errorf("the picker does not say who vouches: %s", page)
	}
	for range maxDynamic - 1 {
		post(f, good)
	}
	if status, _ := post(f, good); status != http.StatusServiceUnavailable {
		t.Errorf("one past the cap: %d", status)
	}
	f.pass(time.Hour)
	if status, _ := post(f, good); status != http.StatusCreated {
		t.Errorf("an hour later: %d", status)
	}
}

func TestSignInRateLimit(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.PerMinute = 3 })
	for i := range 5 {
		want := http.StatusBadRequest
		if i >= 3 {
			want = http.StatusTooManyRequests
		}
		if a := f.emptyRequest(); a != want {
			t.Errorf("request %d: %d, want %d", i+1, a, want)
		}
	}
	if status, _ := f.start(map[string]string{"client_id": "stranger"}); status != http.StatusBadRequest {
		t.Errorf("the sign-in page shares the token endpoint's count: %d", status)
	}
	f.pass(time.Minute)
	if a := f.emptyRequest(); a != http.StatusBadRequest {
		t.Errorf("a minute later: %d", a)
	}
}

// emptyRequest sends an empty token request and returns the status.
func (f *fixture) emptyRequest() int {
	resp, err := f.hub.Client().PostForm(f.hub.URL+TokenPath, url.Values{})
	if err != nil {
		f.t.Fatal(err)
	}
	_ = body(resp)
	return resp.StatusCode
}
