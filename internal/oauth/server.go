// Package oauth is the hub's own authorization server. An interactive client
// sends the owner's browser here. GitHub proves the person is the owner, the
// owner picks the credential the client will act as, and the client gets
// tokens for that credential at one endpoint.
//
// Until GitHub has named the owner, the hub fetches no address that a request
// names, and stores nothing but the audit record of a refused sign-in.
// Dynamic registration is the one exception. It is off by default and capped.
package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/limit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Paths the server answers on.
const (
	MetadataPath  = "/.well-known/oauth-authorization-server"
	AuthorizePath = "/oauth/authorize"
	CallbackPath  = "/oauth/callback"
	ChoosePath    = "/oauth/choose"
	TokenPath     = "/oauth/token"
	RegisterPath  = "/oauth/register"
)

const (
	flowTTL  = 10 * time.Minute
	codeTTL  = time.Minute
	maxFlows = 1000
	// maxDynamic caps the clients that registered themselves.
	maxDynamic = 100
	cookieName = "__Host-hub_signin"
)

// Event is something the owner may want to know about.
type Event struct {
	// Kind is signin, signin_rejected, client_registered or refresh_reused.
	Kind       string
	Credential string
	Device     string
	Alias      string
	Curator    bool
	// Client is the client's ID, and Detail says what happened. Neither
	// holds a token or a code.
	Client  string
	Detail  string
	Address string
}

// Credentials is the part of the identity registry the server needs.
type Credentials interface {
	SignInCaller(credentialID string) (identity.Caller, error)
	SignInChoices(curator bool) []identity.Caller
}

// Options configures a Server.
type Options struct {
	// Issuer is the hub's public address, with no slash at the end.
	Issuer string
	// AgentPath and CuratorPath are the endpoints a token can be for.
	AgentPath   string
	CuratorPath string

	Credentials Credentials
	Store       storage.Store
	Owner       Prover
	// Clients are the ones the owner registered in the config.
	Clients           []Client
	AllowRegistration bool

	AccessTTL  time.Duration
	RefreshTTL time.Duration
	CuratorTTL time.Duration

	// Record saves an event. A sign-in that cannot be recorded fails.
	Record func(context.Context, Event) error
	// Address returns where a request came from.
	Address func(*http.Request) string
	// Failed hears of a failure of the store. It may be nil.
	Failed func(context.Context, error)
	Logger *slog.Logger
	Now    func() time.Time
	// HTTP reads client documents. The default reaches public addresses
	// only.
	HTTP *http.Client
	// PerMinute is how many requests one address may make in a minute.
	PerMinute int
}

// flow is one sign-in on its way through the browser. Flows and codes last
// minutes and stay in memory. A restart costs the owner one more try.
type flow struct {
	id        string
	browser   string // hash of the browser's cookie
	clientID  string
	redirect  string
	state     string
	challenge string
	endpoint  string
	verifier  string // for GitHub
	expires   time.Time

	// The rest is set once GitHub has named the owner.
	proven bool
	client Client
	form   string
}

type code struct {
	flow       *flow
	credential string
	expires    time.Time
	used       bool
	binding    string
}

// Server is the authorization server.
type Server struct {
	opts Options
	// Refreshes have their own count. Behind a tunnel every caller can share
	// one address, and a stranger at the sign-in page must not stop them.
	limit, tokenLimit *limit.Limiter

	// change orders everything that rewrites a binding or a client.
	change sync.Mutex

	mu       sync.RWMutex
	bindings map[string]*binding
	known    map[string]Client
	flows    map[string]*flow // by the state sent to GitHub, then by ID
	codes    map[string]*code // by hash
	retries  map[string]retry // by the used refresh token's hash
}

// New builds a server and loads the sign-ins an earlier hub stored.
func New(ctx context.Context, opts Options) (*Server, error) {
	u, err := url.Parse(opts.Issuer)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "":
		return nil, errors.New("oauth: the issuer must be an https address with no path")
	case opts.Credentials == nil || opts.Store == nil || opts.Owner == nil || opts.Record == nil || opts.Address == nil:
		return nil, errors.New("oauth: Credentials, Store, Owner, Record and Address are required")
	case opts.AccessTTL <= 0 || opts.RefreshTTL <= 0 || opts.CuratorTTL <= 0:
		return nil, errors.New("oauth: every token lifetime must be positive")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.HTTP == nil {
		opts.HTTP = PublicHTTP()
	}
	if opts.PerMinute <= 0 {
		opts.PerMinute = 60
	}
	s := &Server{
		opts: opts, limit: limit.New(opts.PerMinute, time.Minute, opts.Now), tokenLimit: limit.New(opts.PerMinute, time.Minute, opts.Now),
		bindings: map[string]*binding{}, known: map[string]Client{},
		flows: map[string]*flow{}, codes: map[string]*code{}, retries: map[string]retry{},
	}
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Mount adds the server's paths to mux.
func (s *Server) Mount(mux *http.ServeMux) {
	mux.HandleFunc(MetadataPath, s.metadata)
	for pattern, fn := range map[string]http.HandlerFunc{
		"GET " + AuthorizePath: s.authorize,
		"GET " + CallbackPath:  s.callback,
		"GET " + ChoosePath:    s.showChoices,
		"POST " + ChoosePath:   s.choose,
		"POST " + TokenPath:    s.token,
		"POST " + RegisterPath: s.register,
	} {
		count := s.limit
		if pattern == "POST "+TokenPath {
			count = s.tokenLimit
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			secure(w)
			ok, first := count.Allow(limit.Address(s.opts.Address(r)))
			if !ok {
				if first {
					s.opts.Logger.LogAttrs(r.Context(), slog.LevelWarn, "signin_rate_limited", slog.String("address", s.opts.Address(r)))
				}
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many requests, try again in a minute", http.StatusTooManyRequests)
				return
			}
			fn(w, r)
		})
	}
}

func secure(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
}

func (s *Server) metadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet, http.MethodHead:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	doc := map[string]any{
		"issuer":                                         s.opts.Issuer,
		"authorization_endpoint":                         s.opts.Issuer + AuthorizePath,
		"token_endpoint":                                 s.opts.Issuer + TokenPath,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	}
	if s.opts.AllowRegistration {
		doc["registration_endpoint"] = s.opts.Issuer + RegisterPath
	}
	writeJSON(w, http.StatusOK, doc)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// endpointFor returns the endpoint a resource indicator names. A client that
// sends none gets the agents' endpoint, never the curator's.
func (s *Server) endpointFor(resource string) (string, bool) {
	if resource == "" {
		return s.opts.AgentPath, true
	}
	u, err := url.Parse(resource)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		!strings.EqualFold(u.Scheme+"://"+u.Host, s.opts.Issuer) {
		return "", false
	}
	switch p := strings.TrimSuffix(u.Path, "/"); p {
	case s.opts.AgentPath, s.opts.CuratorPath:
		return p, true
	}
	return "", false
}

// local returns a client the hub knows without asking anyone: one from the
// config, or one that registered itself.
func (s *Server) local(id string) (Client, bool) {
	for _, c := range s.opts.Clients {
		if c.ID == id {
			return c, true
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.known[id]
	return c, ok && c.Dynamic
}

var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// authorize starts a sign-in. Every fault here gets a page and not a
// redirect, because nobody has vouched for the redirect address yet.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "resource", "state"} {
		if len(q[k]) > 1 || len(q.Get(k)) > 2000 {
			s.refusePage(w, http.StatusBadRequest, "The client sent "+k+" twice, or at too great a length.")
			return
		}
	}
	f := &flow{
		id: random(), clientID: q.Get("client_id"), redirect: q.Get("redirect_uri"), state: q.Get("state"),
		challenge: q.Get("code_challenge"), verifier: random(), expires: s.opts.Now().Add(flowTTL),
	}
	endpoint, ok := s.endpointFor(q.Get("resource"))
	f.endpoint = endpoint
	problem := ""
	switch {
	case !ok:
		problem = "The client asked for an address that this hub does not serve."
	case q.Get("response_type") != "code":
		problem = "The client asked for a kind of sign-in that this hub does not have."
	case q.Get("code_challenge_method") != "S256" || !challengePattern.MatchString(f.challenge):
		problem = "The client did not send the PKCE S256 challenge that this hub requires."
	case CheckRedirect(f.redirect) != nil:
		problem = "The client gave no return address that this hub accepts."
	}
	if problem == "" {
		if isDocument(f.clientID) {
			if checkDocumentURL(f.clientID) != nil {
				problem = "The client's ID is not an address this hub accepts."
			}
		} else if c, known := s.local(f.clientID); !known {
			problem = "This hub does not know that client."
		} else if !c.allows(f.redirect) {
			problem = "The client gave a return address that it is not registered for."
		}
	}
	if problem != "" {
		s.refusePage(w, http.StatusBadRequest, problem)
		return
	}

	browser := ""
	if c, err := r.Cookie(cookieName); err == nil && challengePattern.MatchString(c.Value) {
		browser = c.Value
	} else {
		browser = random()
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: browser, Path: "/", MaxAge: int(flowTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	f.browser = hash(browser)
	s.addFlow(f)
	http.Redirect(w, r, s.opts.Owner.Begin(f.id, f.verifier, s.opts.Issuer+CallbackPath), http.StatusFound)
}

func (s *Server) addFlow(f *flow) {
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.flows, func(_ string, have *flow) bool { return !now.Before(have.expires) })
	for len(s.flows) >= maxFlows {
		// Drop the oldest, and an unproven one first.
		victim := ""
		for k, have := range s.flows {
			v := s.flows[victim]
			if v == nil || (v.proven && !have.proven) || (v.proven == have.proven && have.expires.Before(v.expires)) {
				victim = k
			}
		}
		delete(s.flows, victim)
	}
	s.flows[f.id] = f
}

// takeFlow removes and returns a flow that belongs to the request's browser.
func (s *Server) takeFlow(r *http.Request, id string, proven bool) (*flow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[id]
	if !ok || f.proven != proven || !s.ownBrowser(r, f) {
		return nil, false
	}
	delete(s.flows, id)
	return f, true
}

func (s *Server) ownBrowser(r *http.Request, f *flow) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && same(hash(c.Value), f.browser) && s.opts.Now().Before(f.expires)
}

func (s *Server) reject(w http.ResponseWriter, r *http.Request, status int, clientID, why, page string) {
	ev := Event{Kind: "signin_rejected", Client: clientID, Detail: why, Address: s.opts.Address(r)}
	// The sign-in is refused either way, and Record reports its own failure.
	_ = s.opts.Record(context.WithoutCancel(r.Context()), ev)
	s.refusePage(w, status, page)
}

// callback takes GitHub's answer.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, ok := s.takeFlow(r, q.Get("state"), false)
	if !ok {
		// An old tab gets here too, and so can anyone, so it is no alert.
		s.opts.Logger.LogAttrs(r.Context(), slog.LevelInfo, "signin_unmatched", slog.String("address", s.opts.Address(r)))
		s.refusePage(w, http.StatusBadRequest, "This sign-in has expired, or it began in another browser. Start again from the client.")
		return
	}
	if q.Get("code") == "" {
		s.opts.Logger.LogAttrs(r.Context(), slog.LevelInfo, "signin_cancelled", slog.String("address", s.opts.Address(r)))
		s.refusePage(w, http.StatusForbidden, "GitHub did not complete the sign-in. Start again from the client.")
		return
	}
	err := s.opts.Owner.Finish(r.Context(), q.Get("code"), f.verifier, s.opts.Issuer+CallbackPath)
	switch {
	case errors.Is(err, ErrNotOwner):
		s.reject(w, r, http.StatusForbidden, f.clientID, "another GitHub account", "That GitHub account does not own this hub.")
		return
	case err != nil:
		s.reject(w, r, http.StatusBadGateway, f.clientID, err.Error(), "GitHub could not confirm the account. Start again from the client.")
		return
	}

	// The owner is at the browser, so the hub may now reach out and store.
	client, err := s.resolve(r, f)
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, f.clientID, err.Error(), "The hub could not accept that client: "+err.Error()+".")
		return
	}
	f.client, f.proven, f.id, f.form = client, true, random(), random()
	f.expires = s.opts.Now().Add(flowTTL)
	s.addFlow(f)
	http.Redirect(w, r, ChoosePath+"?flow="+f.id, http.StatusSeeOther)
}

// resolve returns a flow's client, once it may use the flow's return
// address, and records a client that is new.
func (s *Server) resolve(r *http.Request, f *flow) (Client, error) {
	id := f.clientID
	if !isDocument(id) {
		if c, ok := s.local(id); ok && c.allows(f.redirect) {
			return c, nil
		}
		return Client{}, errors.New("it is no longer registered")
	}
	c, err := fetchDocument(r.Context(), s.opts.HTTP, id)
	if err != nil {
		return Client{}, err
	}
	if !c.allows(f.redirect) {
		return Client{}, errors.New("it gave a return address that its own document does not list")
	}
	s.change.Lock()
	defer s.change.Unlock()
	s.mu.RLock()
	_, seen := s.known[id]
	s.mu.RUnlock()
	if !seen {
		if err := s.addClient(r, c); err != nil {
			return Client{}, errors.New("the hub could not record it. Try again")
		}
	}
	return c, nil
}

// addClient records and stores a client the hub has not met before. The
// caller holds s.change.
func (s *Server) addClient(r *http.Request, c Client) error {
	ctx := context.WithoutCancel(r.Context())
	c.Seen = s.opts.Now().UTC()
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	how := "by its metadata document"
	if c.Dynamic {
		how = "by dynamic registration"
	}
	if err := s.opts.Record(ctx, Event{Kind: "client_registered", Client: c.ID, Detail: cleanName(c.Name) + ", " + how, Address: s.opts.Address(r)}); err != nil {
		return err
	}
	if _, err := s.opts.Store.Write(ctx, clientPrefix+hash(c.ID)+".json", data, storage.Always()); err != nil {
		return err
	}
	s.mu.Lock()
	s.known[c.ID] = c
	s.mu.Unlock()
	return nil
}

func (s *Server) showChoices(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	f, ok := s.flows[r.URL.Query().Get("flow")]
	ok = ok && f.proven && s.ownBrowser(r, f)
	s.mu.RUnlock()
	if !ok {
		s.refusePage(w, http.StatusBadRequest, "This sign-in has expired, or it began in another browser. Start again from the client.")
		return
	}
	s.choicePage(w, f)
}

// choose takes the owner's pick and sends the browser back to the client.
func (s *Server) choose(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.refusePage(w, http.StatusBadRequest, "The form did not parse.")
		return
	}
	id := r.PostForm.Get("flow")
	s.mu.RLock()
	f, ok := s.flows[id]
	ok = ok && f.proven && s.ownBrowser(r, f) && same(r.PostForm.Get("form"), f.form)
	s.mu.RUnlock()
	if ok {
		_, ok = s.takeFlow(r, id, true)
	}
	if !ok {
		s.refusePage(w, http.StatusBadRequest, "This sign-in has expired, or it began in another browser. Start again from the client.")
		return
	}
	if r.PostForm.Get("action") != "allow" {
		s.back(w, r, f, url.Values{"error": {"access_denied"}})
		return
	}
	pick := r.PostForm.Get("credential")
	if !slices.ContainsFunc(s.opts.Credentials.SignInChoices(f.endpoint == s.opts.CuratorPath), func(c identity.Caller) bool { return c.CredentialID == pick }) {
		s.refusePage(w, http.StatusBadRequest, "That credential is not on offer. Start again from the client.")
		return
	}
	value, now := random(), s.opts.Now()
	s.mu.Lock()
	maps.DeleteFunc(s.codes, func(_ string, c *code) bool { return now.After(c.expires.Add(flowTTL)) })
	s.codes[hash(value)] = &code{flow: f, credential: pick, expires: now.Add(codeTTL)}
	s.mu.Unlock()
	s.back(w, r, f, url.Values{"code": {value}})
}

// back returns the browser to the client's own address.
func (s *Server) back(w http.ResponseWriter, r *http.Request, f *flow, v url.Values) {
	u, err := url.Parse(f.redirect)
	if err != nil {
		s.refusePage(w, http.StatusBadRequest, "The client's return address does not parse.")
		return
	}
	q := u.Query()
	for k := range v {
		q.Set(k, v.Get(k))
	}
	if f.state != "" {
		q.Set("state", f.state)
	}
	q.Set("iss", s.opts.Issuer)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// fault is an OAuth error for the client.
type fault struct {
	status      int
	code, about string
}

func (f fault) Error() string { return f.code + ": " + f.about }

func invalidGrant(about string) error { return fault{http.StatusBadRequest, "invalid_grant", about} }

var errNoClient = fault{http.StatusBadRequest, "invalid_client", "client_id is required"}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var out tokens
	err := r.ParseForm()
	if err != nil {
		err = fault{http.StatusBadRequest, "invalid_request", "the form does not parse"}
	} else {
		grant := r.PostForm.Get("grant_type")
		switch {
		case grant == "refresh_token":
			// It looks at the token before it asks for the client.
			out, err = s.refresh(r)
		case r.PostForm.Get("client_id") == "":
			err = errNoClient
		case grant == "authorization_code":
			out, err = s.redeem(r)
		default:
			err = fault{http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token"}
		}
	}
	outcome := "ok"
	var f fault
	switch {
	case errors.As(err, &f):
		outcome = f.code
		writeJSON(w, f.status, map[string]string{"error": f.code, "error_description": f.about})
	case err != nil:
		// A client discards its tokens on invalid_grant, so a failure of
		// the hub's own must never look like one.
		outcome = "error"
		s.opts.Logger.LogAttrs(r.Context(), slog.LevelError, "signin_failure", slog.String("error", err.Error()))
		if s.opts.Failed != nil {
			s.opts.Failed(context.WithoutCancel(r.Context()), err)
		}
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "try again"})
	default:
		w.Header().Set("Pragma", "no-cache")
		writeJSON(w, http.StatusOK, out)
	}
	s.opts.Logger.LogAttrs(r.Context(), slog.LevelInfo, "token", slog.String("grant_type", cleanName(r.PostForm.Get("grant_type"))), slog.String("outcome", outcome))
}

func (s *Server) sameResource(r *http.Request, endpoint string) bool {
	res := r.PostForm.Get("resource")
	if res == "" {
		return true
	}
	got, ok := s.endpointFor(res)
	return ok && got == endpoint
}

// redeem turns a code into tokens. A code works once. A second use means
// somebody copied it, so what the first use issued stops working.
func (s *Server) redeem(r *http.Request) (tokens, error) {
	ctx := context.WithoutCancel(r.Context())
	s.change.Lock()
	defer s.change.Unlock()
	key := hash(r.PostForm.Get("code"))
	s.mu.Lock()
	c, ok := s.codes[key]
	reused := ok && c.used
	if ok {
		// The first try spends the code, whether or not it succeeds.
		c.used = true
	}
	s.mu.Unlock()
	if reused {
		if b, live := s.binding(c.binding); live && b.Ended == "" {
			if err := s.endReused(ctx, r, b, "an authorization code was used twice"); err != nil {
				return tokens{}, err
			}
		}
		return tokens{}, invalidGrant("the code was used already")
	}
	if !ok || !s.opts.Now().Before(c.expires) {
		return tokens{}, invalidGrant("the code is unknown or expired")
	}
	f := c.flow
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case r.PostForm.Get("client_id") != f.clientID:
		return tokens{}, invalidGrant("the code belongs to another client")
	case r.PostForm.Get("redirect_uri") != f.redirect:
		return tokens{}, invalidGrant("redirect_uri is not the one the code was issued for")
	case !same(base64.RawURLEncoding.EncodeToString(sum[:]), f.challenge):
		return tokens{}, invalidGrant("code_verifier does not match")
	case !s.sameResource(r, f.endpoint):
		return tokens{}, fault{http.StatusBadRequest, "invalid_target", "the code is for another resource"}
	}
	caller, err := s.opts.Credentials.SignInCaller(c.credential)
	if err != nil {
		return tokens{}, invalidGrant("the credential no longer works")
	}
	b := &binding{
		ID: hash(random())[:16], Credential: caller.CredentialID, Client: f.clientID, ClientName: f.client.Name,
		Endpoint: f.endpoint, Issued: s.opts.Now().UTC(),
	}
	curator := f.endpoint == s.opts.CuratorPath
	out := s.issue(b, curator)
	if err := s.opts.Record(ctx, Event{
		Kind: "signin", Credential: caller.CredentialID, Alias: caller.Alias, Device: caller.Device, Curator: curator,
		Client: f.clientID, Detail: f.client.Name, Address: s.opts.Address(r),
	}); err != nil {
		return tokens{}, err
	}
	if err := s.save(ctx, b); err != nil {
		return tokens{}, err
	}
	s.mu.Lock()
	c.binding = b.ID
	s.mu.Unlock()
	return out, nil
}

// refresh swaps a refresh token for a new pair. Each works once, and a used
// one that comes back late ends the whole sign-in, whatever else is wrong
// with the request.
func (s *Server) refresh(r *http.Request) (tokens, error) {
	ctx := context.WithoutCancel(r.Context())
	token, client := r.PostForm.Get("refresh_token"), r.PostForm.Get("client_id")
	id, ok := splitToken(refreshKind, token)
	s.change.Lock()
	defer s.change.Unlock()
	now, h := s.opts.Now(), hash(token)
	b, known := s.binding(id)
	ok = ok && known
	s.mu.RLock()
	again, recent := s.retries[h]
	s.mu.RUnlock()
	recent = recent && now.Before(again.until)
	reused := ok && !recent && s.reused(b, token)
	if reused {
		if err := s.endReused(ctx, r, b, "a used refresh token came back"); err != nil {
			return tokens{}, err
		}
	}
	// b is still the sign-in as it was, so a request that is wrong in another
	// way gets the same answer whether or not its token was a used one.
	switch {
	case client == "":
		return tokens{}, errNoClient
	case !ok || b.Client != client:
		return tokens{}, invalidGrant("the refresh token is unknown")
	case b.Ended != "" || !now.Before(b.Expires):
		return tokens{}, invalidGrant("the sign-in has ended")
	case !s.sameResource(r, b.Endpoint):
		return tokens{}, fault{http.StatusBadRequest, "invalid_target", "the sign-in is for another resource"}
	}
	if _, err := s.opts.Credentials.SignInCaller(b.Credential); err != nil {
		return tokens{}, invalidGrant("the credential no longer works")
	}
	switch {
	case reused:
		return tokens{}, invalidGrant("the refresh token was used already, so the sign-in has ended")
	case recent && again.client == client:
		return again.reply, nil
	case !same(b.Refresh, h):
		return tokens{}, invalidGrant("the refresh token is unknown")
	}
	next := b.clone()
	out := s.issue(next, false)
	if err := s.save(ctx, next); err != nil {
		return tokens{}, err
	}
	s.mu.Lock()
	maps.DeleteFunc(s.retries, func(_ string, old retry) bool { return !now.Before(old.until) })
	s.retries[h] = retry{client: client, reply: out, until: now.Add(retryWindow)}
	s.mu.Unlock()
	return out, nil
}

// reused reports whether token is an earlier refresh token of a sign-in that
// still works. The caller rules out a retry.
func (s *Server) reused(b *binding, token string) bool {
	if b.Ended != "" || !s.opts.Now().Before(b.Expires) || same(b.Refresh, hash(token)) || !b.issued(token) {
		return false
	}
	_, err := s.opts.Credentials.SignInCaller(b.Credential)
	return err == nil
}

func (s *Server) endReused(ctx context.Context, r *http.Request, b *binding, why string) error {
	who := s.whose(b)
	return errors.Join(
		s.end(ctx, b, why),
		s.opts.Record(ctx, Event{Kind: "refresh_reused", Credential: b.Credential, Alias: who.Alias, Device: who.Device, Client: b.Client, Detail: why, Address: s.opts.Address(r)}),
	)
}

// register takes a dynamic registration. A client that registers can do
// nothing until the owner signs in and picks a credential for it.
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.opts.AllowRegistration {
		http.NotFound(w, r)
		return
	}
	bad := func(code, about string) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": about})
	}
	var req struct {
		Name         string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		bad("invalid_client_metadata", "the body does not parse")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		bad("invalid_redirect_uri", "send one to ten redirect_uris")
		return
	}
	for _, u := range req.RedirectURIs {
		if err := CheckRedirect(u); err != nil {
			bad("invalid_redirect_uri", err.Error())
			return
		}
	}
	c := Client{ID: "dyn-" + hash(random())[:24], Name: cleanName(req.Name), RedirectURIs: req.RedirectURIs, Dynamic: true}
	if c.Name == "" {
		c.Name = "Unnamed client"
	}
	s.change.Lock()
	defer s.change.Unlock()
	if err := s.makeRoom(r.Context()); err != nil {
		s.opts.Logger.LogAttrs(r.Context(), slog.LevelWarn, "registration_refused", slog.String("error", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "no room for another client"})
		return
	}
	if err := s.addClient(r, c); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "try again"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id": c.ID, "client_name": c.Name, "redirect_uris": c.RedirectURIs, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	})
}

// makeRoom keeps self-registered clients under the cap. It drops the oldest
// one that no sign-in uses and that has had an hour to be picked.
func (s *Server) makeRoom(ctx context.Context) error {
	s.mu.RLock()
	bound := map[string]bool{}
	for _, b := range s.bindings {
		bound[b.Client] = true
	}
	total, oldest := 0, Client{}
	for _, c := range s.known {
		if !c.Dynamic {
			continue
		}
		total++
		if !bound[c.ID] && (oldest.ID == "" || c.Seen.Before(oldest.Seen)) {
			oldest = c
		}
	}
	s.mu.RUnlock()
	if total < maxDynamic {
		return nil
	}
	if oldest.ID == "" || s.opts.Now().Sub(oldest.Seen) < time.Hour {
		return errors.New("every place for a self-registered client is taken")
	}
	if err := s.opts.Store.Delete(ctx, clientPrefix+hash(oldest.ID)+".json"); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.known, oldest.ID)
	s.mu.Unlock()
	return nil
}
