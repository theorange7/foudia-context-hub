package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// owner stands in for GitHub. It sends the browser straight back.
type owner struct{ refuse bool }

func (owner) Begin(state, _, callback string) string {
	return callback + "?" + url.Values{"state": {state}, "code": {"made-up"}}.Encode()
}

func (o owner) Finish(context.Context, string, string, string) error {
	if o.refuse {
		return oauth.ErrNotOwner
	}
	return nil
}

const appCallback = "https://app.example.com/callback"

type signInFixture struct {
	*fixture
	web *httptest.Server
}

func newSignInFixture(t *testing.T, change func(*server.SignIn)) *signInFixture {
	t.Helper()
	f := &signInFixture{fixture: &fixture{instance: memory.New("instance"), alerts: &alert.Recorder{}, logs: &bytes.Buffer{}}}
	f.identity = identity.NewRegistry(f.instance, nil)
	var h http.Handler
	f.web = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(f.web.Close)
	f.url = f.web.URL
	in := &server.SignIn{
		Owner: owner{}, Credentials: f.identity, AccessTTL: time.Hour, RefreshTTL: 24 * time.Hour, CuratorTTL: time.Hour,
		Clients: []oauth.Client{{ID: "acme-app", Name: "Acme app", RedirectURIs: []string{appCallback}}},
	}
	if change != nil {
		change(in)
	}
	hub, err := server.New(context.Background(), server.Options{
		Version: "test", Identity: f.identity, Instance: f.instance, Spaces: map[string]storage.Store{"home": memory.New("home")},
		Alerts: f.alerts, PublicURL: f.web.URL, SignIn: in,
	})
	if err != nil {
		t.Fatal(err)
	}
	h = hub.Handler()
	return f
}

var field = regexp.MustCompile(`name="(flow|form)" value="([^"]+)"`)

// browse plays the owner's browser: it follows the sign-in to the picker,
// picks a credential and returns what the client's address receives.
func (f *signInFixture) browse(address, credential string) (url.Values, error) {
	jar, _ := cookiejar.New(nil)
	c := *f.web.Client()
	c.Jar = jar
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "app.example.com" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err := c.Get(address)
	if err != nil {
		return nil, err
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	v := url.Values{"credential": {credential}, "action": {"allow"}}
	for _, m := range field.FindAllStringSubmatch(string(page), -1) {
		v.Set(m[1], m[2])
	}
	if v.Get("flow") == "" {
		return nil, errors.New("no picker: " + string(page))
	}
	resp, err = c.PostForm(f.url+oauth.ChoosePath, v)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	to, err := resp.Location()
	if err != nil {
		return nil, err
	}
	return to.Query(), nil
}

// connectBySignIn uses the MCP SDK's own client, which finds the sign-in
// server from the hub's 401.
func (f *signInFixture) connectBySignIn(t *testing.T, path, credential string, change func(*auth.AuthorizationCodeHandlerConfig)) (*mcp.ClientSession, error) {
	t.Helper()
	cfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL: appCallback, Client: f.web.Client(),
		AuthorizationCodeFetcher: func(_ context.Context, a *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			got, err := f.browse(a.URL, credential)
			if err != nil {
				return nil, err
			}
			return &auth.AuthorizationResult{Code: got.Get("code"), State: got.Get("state"), Iss: got.Get("iss")}, nil
		},
	}
	change(cfg)
	h, err := auth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "test"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: f.url + path, HTTPClient: f.web.Client(), OAuthHandler: h,
	}, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

func byHand(c *auth.AuthorizationCodeHandlerConfig) {
	c.PreregisteredClient = &oauthex.ClientCredentials{ClientID: "acme-app"}
}

func enrolSignIn(t *testing.T, r *identity.Registry, alias string, curator bool, grants ...identity.Grant) identity.Credential {
	t.Helper()
	c, token, err := r.Enrol(context.Background(), identity.EnrolRequest{Alias: alias, Curator: curator, SignIn: true, Grants: grants})
	if err != nil || token != "" {
		t.Fatalf("enrol: %q, %v", token, err)
	}
	return c
}

func (f *signInFixture) kinds() string {
	var out []string
	for _, a := range f.alerts.Alerts() {
		out = append(out, string(a.Kind))
	}
	return strings.Join(out, " ")
}

func TestClientsSignInByEveryRoute(t *testing.T) {
	docs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": "https://" + r.Host + r.URL.Path, "client_name": "Doc app",
			"redirect_uris": []string{appCallback}, "token_endpoint_auth_method": "none",
		})
	}))
	t.Cleanup(docs.Close)
	routes := map[string]struct {
		change func(*auth.AuthorizationCodeHandlerConfig)
		alerts string
	}{
		"by hand": {byHand, ""},
		"by document": {func(c *auth.AuthorizationCodeHandlerConfig) {
			c.ClientIDMetadataDocumentConfig = &auth.ClientIDMetadataDocumentConfig{URL: docs.URL + "/client.json"}
		}, "client_registered"},
		"by registering itself": {func(c *auth.AuthorizationCodeHandlerConfig) {
			c.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName: "Self app", RedirectURIs: []string{appCallback}}}
		}, "client_registered"},
	}
	for name, route := range routes {
		t.Run(name, func(t *testing.T) {
			f := newSignInFixture(t, func(in *server.SignIn) {
				in.AllowRegistration, in.HTTP = true, docs.Client()
				// The client refreshes a token this short before every call.
				in.AccessTTL = 5 * time.Second
			})
			cred := enrolSignIn(t, f.identity, "scribe", anAgent, identity.Grant{Access: identity.Write, Space: "home"})
			cs, err := f.connectBySignIn(t, server.AgentPath, cred.ID, route.change)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "check_in", Arguments: map[string]any{"space": "home", "intent": "look around"}})
				if err != nil || res.IsError {
					t.Fatalf("check_in: %+v, %v", res, err)
				}
				if got := resultJSON(t, res); !strings.Contains(got, "scribe") {
					t.Errorf("check_in = %s", got)
				}
			}
			// The first request carries no token, which is how a client finds
			// out where to sign in. It raises no alert.
			want := strings.TrimSpace(route.alerts + " agent_signin")
			if got := f.kinds(); got != want {
				t.Errorf("alerts = %q, want %q", got, want)
			}
			if err := f.identity.Revoke(context.Background(), cred.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "check_in", Arguments: map[string]any{"space": "home", "intent": "look around"}}); err == nil {
				t.Error("the client outlived its credential")
			}
		})
	}
}

func TestCuratorSignsInAtItsOwnEndpoint(t *testing.T) {
	f := newSignInFixture(t, nil)
	keeper := enrolSignIn(t, f.identity, "keeper", theCurator)
	if _, err := f.connectBySignIn(t, server.AgentPath, keeper.ID, byHand); err == nil {
		t.Error("the curator signed in at the agents' endpoint")
	}
	cs, err := f.connectBySignIn(t, server.CuratorPath, keeper.ID, byHand)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Error(err)
	}
	if k := f.kinds(); !strings.Contains(k, "curator_signin") || strings.Contains(k, "agent_signin") {
		t.Errorf("alerts = %q", f.kinds())
	}
	found := false
	for _, r := range chainRecords(t, f.instance) {
		found = found || r.Event == "signin" && r.Alias == "keeper" && r.Credential == keeper.ID && r.Outcome == "ok"
	}
	if !found {
		t.Error("the sign-in is not on the instance chain")
	}
}

func TestAStrangerIsRefusedAndReported(t *testing.T) {
	f := newSignInFixture(t, func(in *server.SignIn) { in.Owner = owner{refuse: true} })
	cred := enrolSignIn(t, f.identity, "scribe", anAgent)
	if _, err := f.connectBySignIn(t, server.AgentPath, cred.ID, byHand); err == nil {
		t.Fatal("a stranger signed in")
	}
	if !strings.Contains(f.kinds(), "signin_rejected") {
		t.Errorf("alerts = %q", f.kinds())
	}
}

func TestMetadataNamesTheSignInServer(t *testing.T) {
	read := func(c *http.Client, address string) (int, map[string]any) {
		resp, err := c.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	f := newSignInFixture(t, nil)
	_, prm := read(f.web.Client(), f.url+"/.well-known/oauth-protected-resource/mcp")
	if s, _ := prm["authorization_servers"].([]any); len(s) != 1 || s[0] != f.url || prm["resource"] != f.url+"/mcp" {
		t.Errorf("resource metadata = %v", prm)
	}
	_, as := read(f.web.Client(), f.url+oauth.MetadataPath)
	if as["issuer"] != f.url || as["authorization_response_iss_parameter_supported"] != true || as["registration_endpoint"] != nil || as["jwks_uri"] != nil {
		t.Errorf("server metadata = %v", as)
	}
	off := newFixture(t)
	if status, _ := read(http.DefaultClient, off.url+oauth.MetadataPath); status != http.StatusNotFound {
		t.Errorf("with sign-in off the metadata answers %d", status)
	}
	if _, prm := read(http.DefaultClient, off.url+"/.well-known/oauth-protected-resource/mcp"); prm["authorization_servers"] != nil {
		t.Errorf("with sign-in off: %v", prm)
	}
}
