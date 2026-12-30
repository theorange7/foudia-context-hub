package oauth

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

const (
	bindingPrefix = "oauth/bindings/"
	clientPrefix  = "oauth/clients/"

	accessKind  = "hubat"
	refreshKind = "hubrt"

	// maxAccess is how many access tokens a binding remembers.
	maxAccess = 100
	// retryWindow is how long a repeated refresh gets the same answer. A
	// client that lost the reply, or that refreshed twice at once, would
	// otherwise look like a thief.
	retryWindow = 30 * time.Second
	// keepEnded is how long a finished binding stays in the store.
	keepEnded = 7 * 24 * time.Hour
)

// binding is one client bound to one credential at one endpoint by one
// sign-in. It holds only hashes of its tokens, and a key that tells which
// refresh tokens it issued. The key makes no token that works, because the
// current one has to match its hash.
type binding struct {
	ID         string `json:"id"`
	Credential string `json:"credential"`
	Client     string `json:"client_id"`
	ClientName string `json:"client_name"`
	// Endpoint is the path the tokens work at, and nowhere else.
	Endpoint string    `json:"endpoint"`
	Issued   time.Time `json:"issued"`
	// Refreshed is when it last got a token.
	Refreshed time.Time `json:"refreshed,omitzero"`
	// Expires is when the last token stops working.
	Expires time.Time `json:"expires"`
	Ended   string    `json:"ended,omitempty"`
	Refresh string    `json:"refresh,omitempty"`
	// Key marks the refresh tokens. A binding from an earlier hub has none
	// until its next refresh.
	Key string `json:"key,omitempty"`
	// Spent lists used refresh tokens from before the binding had a key. It
	// does not grow after that.
	Spent  []string      `json:"spent,omitempty"`
	Access []accessToken `json:"access"`

	// unsaved means the end is in memory only, because the store failed. The
	// binding stays listed, so the owner can end it again.
	unsaved bool
}

type accessToken struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

func (b *binding) clone() *binding {
	c := *b
	c.Spent, c.Access = slices.Clone(b.Spent), slices.Clone(b.Access)
	return &c
}

// tokens is the token endpoint's answer.
type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

type retry struct {
	client string
	reply  tokens
	until  time.Time
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func splitToken(kind, token string) (id string, ok bool) {
	parts := strings.SplitN(token, "_", 3)
	return partAt(parts, 1), len(parts) == 3 && parts[0] == kind && len(parts[1]) == 16
}

func partAt(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return ""
}

func same(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// mark returns what follows the last dot of a refresh token.
func (b *binding) mark(body string) string {
	m := hmac.New(sha256.New, []byte(b.Key))
	m.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// issued reports whether b ever issued a refresh token. The mark answers for
// any number of them, so a thief cannot refresh until an old one is forgotten,
// and a stranger cannot make one up.
func (b *binding) issued(token string) bool {
	if i := strings.LastIndexByte(token, '.'); b.Key != "" && i >= 0 && same(b.mark(token[:i]), token[i+1:]) {
		return true
	}
	h := hash(token)
	return same(b.Refresh, h) || slices.ContainsFunc(b.Spent, func(spent string) bool { return same(spent, h) })
}

// issue adds an access token to b, and a refresh token where the endpoint
// has one.
func (s *Server) issue(b *binding, curator bool) tokens {
	now := s.opts.Now().UTC()
	// A token that ran out lately stays known, so that a client that still
	// presents it is told it expired and raises no alert.
	b.Access = slices.DeleteFunc(b.Access, func(a accessToken) bool { return now.After(a.Expires.Add(24 * time.Hour)) })
	b.Access = b.Access[max(0, len(b.Access)-maxAccess):]
	ttl := s.opts.AccessTTL
	if curator {
		ttl = s.opts.CuratorTTL
	}
	out := tokens{AccessToken: accessKind + "_" + b.ID + "_" + random(), TokenType: "Bearer", ExpiresIn: int64(ttl / time.Second)}
	b.Access = append(b.Access, accessToken{Hash: hash(out.AccessToken), Expires: now.Add(ttl)})
	b.Expires, b.Refreshed = now.Add(ttl), now
	if !curator {
		if b.Key == "" {
			if b.Refresh != "" {
				// An earlier hub issued it, without a mark.
				b.Spent = append(b.Spent, b.Refresh)
			}
			b.Key = random()
		}
		body := refreshKind + "_" + b.ID + "_" + random()
		out.RefreshToken = body + "." + b.mark(body)
		b.Refresh = hash(out.RefreshToken)
		b.Expires = now.Add(s.opts.RefreshTTL)
	}
	return out
}

// save writes a binding and then makes it current. The hub's lease makes it
// the only writer, and s.change orders the writes, so memory is the truth
// when an answer from the store is lost.
func (s *Server) save(ctx context.Context, b *binding) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if _, err := s.opts.Store.Write(ctx, bindingPrefix+b.ID+".json", data, storage.Always()); err != nil {
		return fmt.Errorf("oauth: save sign-in: %w", err)
	}
	s.mu.Lock()
	s.bindings[b.ID] = b
	s.mu.Unlock()
	return nil
}

func (s *Server) binding(id string) (*binding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bindings[id]
	return b, ok
}

// end stops every token of a binding. It takes effect even when the store
// fails, for as long as this hub runs.
func (s *Server) end(ctx context.Context, b *binding, why string) error {
	ended := b.clone()
	ended.Ended, ended.Expires = why, s.opts.Now().UTC()
	pending := ended.clone()
	pending.unsaved = true
	s.mu.Lock()
	s.bindings[b.ID] = pending
	s.mu.Unlock()
	return s.save(ctx, ended)
}

// IsToken reports whether a bearer token came from a sign-in.
func IsToken(token string) bool { return strings.HasPrefix(token, accessKind+"_") }

// ErrWrongEndpoint means a token was issued for another endpoint.
var ErrWrongEndpoint = errors.New("oauth: the token is for another endpoint")

// Authenticate resolves an access token at an endpoint path. The credential
// is looked up each time, so a revoke applies to the next request.
func (s *Server) Authenticate(token, endpoint string) (identity.Caller, error) {
	id, ok := splitToken(accessKind, token)
	if !ok {
		return identity.Caller{}, identity.ErrUnauthenticated
	}
	b, ok := s.binding(id)
	if !ok {
		return identity.Caller{}, identity.ErrUnauthenticated
	}
	h := hash(token)
	i := slices.IndexFunc(b.Access, func(a accessToken) bool { return same(a.Hash, h) })
	switch {
	case i < 0:
		return identity.Caller{}, identity.ErrUnauthenticated
	case b.Endpoint != endpoint:
		return s.whose(b), ErrWrongEndpoint
	case b.Ended != "":
		return s.whose(b), identity.ErrRevoked
	case !s.opts.Now().Before(b.Access[i].Expires):
		return s.whose(b), identity.ErrExpired
	}
	caller, err := s.opts.Credentials.SignInCaller(b.Credential)
	if err != nil {
		return caller, err
	}
	caller.Expires = b.Access[i].Expires
	return caller, nil
}

// whose names the credential behind a token that no longer works, for the
// alert. Authenticate returns it beside the error.
func (s *Server) whose(b *binding) identity.Caller {
	c, _ := s.opts.Credentials.SignInCaller(b.Credential)
	return c
}

// App is a client that is connected through a sign-in, as the owner sees it.
type App struct {
	ID         string `json:"id"`
	Credential string `json:"credential"`
	Client     string `json:"client_id"`
	Name       string `json:"name"`
	// Since is when the owner allowed it, and Refreshed when it last fetched
	// a token.
	Since     time.Time `json:"since"`
	Refreshed time.Time `json:"refreshed"`
	Expires   time.Time `json:"expires"`
}

// Apps lists the sign-ins that still work, and any whose end is not saved,
// oldest first.
func (s *Server) Apps() []App {
	now := s.opts.Now()
	s.mu.RLock()
	live := make([]*binding, 0, len(s.bindings))
	for _, b := range s.bindings {
		if b.unsaved || b.Ended == "" && now.Before(b.Expires) {
			live = append(live, b)
		}
	}
	s.mu.RUnlock()
	out := []App{}
	for _, b := range live {
		if _, err := s.opts.Credentials.SignInCaller(b.Credential); err != nil {
			continue
		}
		a := App{ID: b.ID, Credential: b.Credential, Client: b.Client, Name: b.ClientName, Since: b.Issued, Refreshed: b.Issued, Expires: b.Expires}
		if b.Refreshed.After(a.Refreshed) {
			a.Refreshed = b.Refreshed
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b App) int { return cmp.Or(a.Since.Compare(b.Since), strings.Compare(a.ID, b.ID)) })
	return out
}

// ErrNoApp means no sign-in has the ID.
var ErrNoApp = errors.New("oauth: no app is connected under that ID")

// Disconnect ends one app's sign-in. Its credential keeps working for every
// other app. It takes effect at once, even when the store fails.
func (s *Server) Disconnect(ctx context.Context, id string) error {
	s.change.Lock()
	defer s.change.Unlock()
	b, ok := s.binding(id)
	switch {
	case !ok || b.Ended != "" && !b.unsaved:
		return ErrNoApp
	case b.unsaved:
		again := b.clone()
		again.unsaved = false
		return s.save(ctx, again)
	}
	return s.end(ctx, b, "disconnected by the owner")
}

// load reads the bindings and clients an earlier hub stored, and deletes
// bindings that ended a while ago.
func (s *Server) load(ctx context.Context) error {
	each := func(prefix string, fn func(key string, data []byte) error) error {
		cursor := ""
		for {
			page, err := s.opts.Store.List(ctx, prefix, cursor, 1000)
			if err != nil {
				return err
			}
			for _, k := range page.Keys {
				obj, err := s.opts.Store.Read(ctx, k)
				if err != nil {
					return err
				}
				if err := fn(k, obj.Data); err != nil {
					return fmt.Errorf("%s: %w", k, err)
				}
			}
			if page.Next == "" {
				return nil
			}
			cursor = page.Next
		}
	}
	var old []string
	err := each(bindingPrefix, func(key string, data []byte) error {
		var b binding
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		if s.opts.Now().After(b.Expires.Add(keepEnded)) {
			old = append(old, key)
			return nil
		}
		s.bindings[b.ID] = &b
		return nil
	})
	if err != nil {
		return fmt.Errorf("oauth: load sign-ins: %w", err)
	}
	for _, k := range old {
		if err := s.opts.Store.Delete(ctx, k); err != nil {
			return fmt.Errorf("oauth: delete an old sign-in: %w", err)
		}
	}
	err = each(clientPrefix, func(_ string, data []byte) error {
		var c Client
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		s.known[c.ID] = c
		return nil
	})
	if err != nil {
		return fmt.Errorf("oauth: load clients: %w", err)
	}
	return nil
}
