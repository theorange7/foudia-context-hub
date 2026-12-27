package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

const (
	credentialPrefix = "registry/credentials/"
	connectionPrefix = "connections/"
)

// OwnerAlias stamps what the owner does through hubctl. No agent may hold
// it.
const OwnerAlias = "owner"

var aliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// Registry is the Service the hub runs. It keeps credentials in memory and
// writes each change through to the instance container.
type Registry struct {
	store storage.Store
	now   func() time.Time
	// CuratorTTL is how long a curator credential lasts. The default is
	// one hour.
	CuratorTTL time.Duration

	mu          sync.RWMutex
	credentials map[string]*Credential
	connections map[string]*Connection
	// unsaved holds the keys of connections seen since the last Flush.
	unsaved map[string]bool
}

var _ Service = (*Registry)(nil)

// NewRegistry returns a registry backed by the instance container.
func NewRegistry(store storage.Store, now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		store:       store,
		now:         now,
		credentials: make(map[string]*Credential),
		connections: make(map[string]*Connection),
		unsaved:     make(map[string]bool),
	}
}

func eachJSON(ctx context.Context, store storage.Store, prefix string, fn func(data []byte) error) error {
	cursor := ""
	for {
		page, err := store.List(ctx, prefix, cursor, 1000)
		if err != nil {
			return err
		}
		for _, k := range page.Keys {
			obj, err := store.Read(ctx, k)
			if err != nil {
				return err
			}
			if err := fn(obj.Data); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		if page.Next == "" {
			return nil
		}
		cursor = page.Next
	}
}

// Load reads the credentials and connections that an earlier hub stored.
func (r *Registry) Load(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := eachJSON(ctx, r.store, credentialPrefix, func(data []byte) error {
		var c Credential
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		r.credentials[c.ID] = &c
		return nil
	})
	if err != nil {
		return fmt.Errorf("identity: load credentials: %w", err)
	}
	err = eachJSON(ctx, r.store, connectionPrefix, func(data []byte) error {
		var c Connection
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		if cred, ok := r.credentials[c.CredentialID]; ok && !cred.Revoked {
			r.connections[c.CredentialID+"|"+c.Address] = &c
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("identity: load connections: %w", err)
	}
	return nil
}

// Flush saves the connections seen since the last call. Observe runs on
// every request, so it leaves the store alone.
func (r *Registry) Flush(ctx context.Context) error {
	r.mu.Lock()
	pending := make(map[string]Connection, len(r.unsaved))
	for k := range r.unsaved {
		if c, ok := r.connections[k]; ok {
			pending[k] = *c
		}
	}
	r.unsaved = make(map[string]bool)
	r.mu.Unlock()
	var firstErr error
	for k, c := range pending {
		data, err := json.Marshal(c)
		if err == nil {
			sum := sha256.Sum256([]byte(c.Address))
			_, err = r.store.Write(ctx, connectionPrefix+c.CredentialID+"/"+hex.EncodeToString(sum[:8])+".json", data, storage.Always())
		}
		if err != nil {
			r.mu.Lock()
			r.unsaved[k] = true
			r.mu.Unlock()
			if firstErr == nil {
				firstErr = fmt.Errorf("identity: save connection: %w", err)
			}
		}
	}
	return firstErr
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CheckEnrol reports whether Enrol would accept a request, and changes
// nothing. A reader's grants stop at read, and only one live credential
// holds an alias and device pair.
func (r *Registry) CheckEnrol(req EnrolRequest) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.checkEnrol(req)
}

func (r *Registry) checkEnrol(req EnrolRequest) error {
	if !aliasPattern.MatchString(req.Alias) {
		return fmt.Errorf("%w: alias must match %s", ErrInvalid, aliasPattern)
	}
	if req.Alias == OwnerAlias {
		return fmt.Errorf("%w: the alias %q is reserved for you", ErrInvalid, OwnerAlias)
	}
	switch req.Tier {
	case Reader, Writer, Curator:
	default:
		return fmt.Errorf("%w: unknown tier %q", ErrInvalid, req.Tier)
	}
	for _, g := range req.Grants {
		if err := checkGrant(req.Tier, g); err != nil {
			return err
		}
	}
	for _, c := range r.credentials {
		if r.live(c) && c.Alias == req.Alias && c.Device == req.Device {
			return fmt.Errorf("%w: a credential for this alias and device exists", ErrInvalid)
		}
	}
	return nil
}

func checkGrant(tier Tier, g Grant) error {
	switch {
	case g.Space == "":
		return fmt.Errorf("%w: a grant needs a space", ErrInvalid)
	case tier == Reader && g.Access > Read:
		return fmt.Errorf("%w: a reader cannot hold write", ErrInvalid)
	case tier == Curator:
		return fmt.Errorf("%w: the curator has full access and takes no grants", ErrInvalid)
	}
	return nil
}

// live reports whether a credential still works. The caller holds the lock.
func (r *Registry) live(c *Credential) bool {
	return !c.Revoked && (c.Expires.IsZero() || r.now().Before(c.Expires))
}

// Enrol creates a credential.
func (r *Registry) Enrol(ctx context.Context, req EnrolRequest) (Credential, string, error) {
	id, err := randomHex(8)
	if err != nil {
		return Credential{}, "", err
	}
	secret, err := randomHex(32)
	if err != nil {
		return Credential{}, "", err
	}
	token := "hub_" + id + "_" + secret
	hash := hashToken(token)
	if req.SignIn {
		token, hash = "", ""
	}
	cred := Credential{
		ID:        id,
		Alias:     req.Alias,
		Tier:      req.Tier,
		Grants:    append([]Grant(nil), req.Grants...),
		Device:    req.Device,
		Vendor:    req.Vendor,
		Model:     req.Model,
		Client:    req.Client,
		SignIn:    req.SignIn,
		TokenHash: hash,
		Issued:    r.now().UTC(),
	}
	if req.Tier == Curator && !req.SignIn {
		ttl := r.CuratorTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		cred.Expires = cred.Issued.Add(ttl)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.checkEnrol(req); err != nil {
		return Credential{}, "", err
	}
	if err := r.save(ctx, &cred, storage.IfAbsent()); err != nil {
		return Credential{}, "", err
	}
	r.credentials[id] = &cred
	return cred, token, nil
}

func (r *Registry) save(ctx context.Context, c *Credential, cond storage.Condition) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err := r.store.Write(ctx, credentialPrefix+c.ID+".json", data, cond); err != nil {
		return fmt.Errorf("identity: save credential: %w", err)
	}
	return nil
}

// Authenticate resolves a token of the form hub_<id>_<secret>.
func (r *Registry) Authenticate(_ context.Context, token string) (Caller, error) {
	parts := strings.SplitN(token, "_", 3)
	if len(parts) != 3 || parts[0] != "hub" {
		return Caller{}, ErrUnauthenticated
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.credentials[parts[1]]
	if !ok || c.TokenHash == "" {
		return Caller{}, ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(c.TokenHash)) != 1 {
		return Caller{}, ErrUnauthenticated
	}
	if c.Revoked {
		return Caller{CredentialID: c.ID, Alias: c.Alias}, ErrRevoked
	}
	if !c.Expires.IsZero() && !r.now().Before(c.Expires) {
		return Caller{CredentialID: c.ID, Alias: c.Alias}, ErrExpired
	}
	return Caller{CredentialID: c.ID, Alias: c.Alias, Tier: c.Tier, Expires: c.Expires}, nil
}

// SignInCaller resolves a credential that a client signed in to.
func (r *Registry) SignInCaller(credentialID string) (Caller, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.credentials[credentialID]
	switch {
	case !ok || !c.SignIn:
		return Caller{}, ErrUnauthenticated
	case c.Revoked:
		// The caller is named beside the error, so an alert can say whose
		// credential it was.
		return Caller{CredentialID: c.ID, Alias: c.Alias}, ErrRevoked
	}
	return Caller{CredentialID: c.ID, Alias: c.Alias, Tier: c.Tier}, nil
}

// SignInChoices lists the live credentials a client can bind to. The curator
// has its own endpoint, so it is never offered beside the others.
func (r *Registry) SignInChoices(curator bool) []Caller {
	var out []Caller
	for _, c := range r.Credentials() {
		if c.SignIn && !c.Revoked && (c.Tier == Curator) == curator {
			out = append(out, Caller{CredentialID: c.ID, Alias: c.Alias, Tier: c.Tier})
		}
	}
	return out
}

// Authorise checks the caller's tier and grants as they stand now, so a
// change to a credential applies to its next request.
func (r *Registry) Authorise(_ context.Context, caller Caller, space, path string, need Access) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.credentials[caller.CredentialID]
	if !ok || c.Revoked {
		return ErrRevoked
	}
	if !c.Expires.IsZero() && !r.now().Before(c.Expires) {
		return ErrExpired
	}
	if c.Tier == Curator {
		return nil
	}
	if need == Write && c.Tier == Reader {
		return ErrDeniedTier
	}
	if Resolve(c.Grants, space, path) < need {
		return ErrDeniedScope
	}
	return nil
}

// Observe records the use of a credential from an address.
func (r *Registry) Observe(_ context.Context, caller Caller, address, clientName string) {
	now := r.now().UTC()
	key := caller.CredentialID + "|" + address
	r.mu.Lock()
	defer r.mu.Unlock()
	conn, ok := r.connections[key]
	if !ok {
		conn = &Connection{CredentialID: caller.CredentialID, Alias: caller.Alias, Address: address, FirstSeen: now}
		r.connections[key] = conn
	}
	if clientName != "" {
		conn.ClientName = clientName
	}
	conn.LastSeen = now
	r.unsaved[key] = true
}

// Credentials lists every credential by alias, without its token hash.
func (r *Registry) Credentials() []Credential {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Credential, 0, len(r.credentials))
	for _, c := range r.credentials {
		v := *c
		v.TokenHash = ""
		v.Grants = append([]Grant{}, c.Grants...)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].Issued.Before(out[j].Issued)
	})
	return out
}

// Find returns the credential with an ID, or the one live credential with
// an alias.
func (r *Registry) Find(idOrAlias string) (Credential, error) {
	var found []Credential
	for _, c := range r.Credentials() {
		if c.ID == idOrAlias {
			return c, nil
		}
		r.mu.RLock()
		live := r.live(&c)
		r.mu.RUnlock()
		if live && c.Alias == idOrAlias {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return Credential{}, fmt.Errorf("%w: no credential has the ID or alias %q", ErrInvalid, idOrAlias)
	case 1:
		return found[0], nil
	}
	return Credential{}, fmt.Errorf("%w: %d credentials share the alias %q. Name one by its ID", ErrInvalid, len(found), idOrAlias)
}

// CheckGrant reports whether SetGrant would accept a grant.
func (r *Registry) CheckGrant(credentialID string, g Grant) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.credentials[credentialID]
	if !ok || !r.live(c) {
		return fmt.Errorf("%w: no such live credential", ErrInvalid)
	}
	return checkGrant(c.Tier, g)
}

// SetGrant adds a grant, or replaces the one on the same space and path. It
// applies to the credential's next request.
func (r *Registry) SetGrant(ctx context.Context, credentialID string, g Grant) error {
	return r.changeGrants(ctx, credentialID, g, true)
}

// RemoveGrant takes away the grant on a space and path.
func (r *Registry) RemoveGrant(ctx context.Context, credentialID, space, path string) error {
	return r.changeGrants(ctx, credentialID, Grant{Space: space, Path: path}, false)
}

func (r *Registry) changeGrants(ctx context.Context, credentialID string, g Grant, set bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.credentials[credentialID]
	if !ok || !r.live(c) {
		return fmt.Errorf("%w: no such live credential", ErrInvalid)
	}
	if set {
		if err := checkGrant(c.Tier, g); err != nil {
			return err
		}
	}
	changed := *c
	changed.Grants = []Grant{}
	had := false
	for _, have := range c.Grants {
		if have.Space == g.Space && have.Path == g.Path {
			had = true
			continue
		}
		changed.Grants = append(changed.Grants, have)
	}
	if set {
		changed.Grants = append(changed.Grants, g)
	} else if !had {
		return fmt.Errorf("%w: the credential has no grant on that path", ErrInvalid)
	}
	if err := r.save(ctx, &changed, storage.Always()); err != nil {
		return err
	}
	r.credentials[credentialID] = &changed
	return nil
}

// Connections lists observed connections, most recent first.
func (r *Registry) Connections(context.Context) []Connection {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Connection, 0, len(r.connections))
	for _, c := range r.connections {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// GrantsUnder lists live credentials' grants on a path or below it.
func (r *Registry) GrantsUnder(_ context.Context, space, path string) []GrantHolder {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []GrantHolder
	for _, c := range r.credentials {
		if c.Revoked {
			continue
		}
		for _, g := range c.Grants {
			if g.Space == space && g.Path != "" && (g.Path == path || strings.HasPrefix(g.Path, strings.TrimSuffix(path, "/")+"/")) {
				out = append(out, GrantHolder{Alias: c.Alias, Grant: g})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].Grant.Path < out[j].Grant.Path
	})
	return out
}

// Revoke disables one credential and drops its connections.
func (r *Registry) Revoke(ctx context.Context, credentialID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.credentials[credentialID]
	if !ok {
		return fmt.Errorf("%w: no such credential", ErrInvalid)
	}
	revoked := *c
	revoked.Revoked = true
	if err := r.save(ctx, &revoked, storage.Always()); err != nil {
		return err
	}
	c.Revoked = true
	for k, conn := range r.connections {
		if conn.CredentialID == credentialID {
			delete(r.connections, k)
			delete(r.unsaved, k)
		}
	}
	return nil
}
