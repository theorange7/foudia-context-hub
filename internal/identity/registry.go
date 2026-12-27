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

const credentialPrefix = "registry/credentials/"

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
	}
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

// Enrol creates a credential. A reader's grants stop at read, and only one
// credential holds an alias and device pair.
func (r *Registry) Enrol(ctx context.Context, req EnrolRequest) (Credential, string, error) {
	if !aliasPattern.MatchString(req.Alias) {
		return Credential{}, "", fmt.Errorf("%w: alias must match %s", ErrInvalid, aliasPattern)
	}
	switch req.Tier {
	case Reader, Writer, Curator:
	default:
		return Credential{}, "", fmt.Errorf("%w: unknown tier %q", ErrInvalid, req.Tier)
	}
	for _, g := range req.Grants {
		if g.Space == "" {
			return Credential{}, "", fmt.Errorf("%w: a grant needs a space", ErrInvalid)
		}
		if req.Tier == Reader && g.Access > Read {
			return Credential{}, "", fmt.Errorf("%w: a reader cannot hold write", ErrInvalid)
		}
	}

	id, err := randomHex(8)
	if err != nil {
		return Credential{}, "", err
	}
	secret, err := randomHex(32)
	if err != nil {
		return Credential{}, "", err
	}
	token := "hub_" + id + "_" + secret
	cred := Credential{
		ID:        id,
		Alias:     req.Alias,
		Tier:      req.Tier,
		Grants:    append([]Grant(nil), req.Grants...),
		Device:    req.Device,
		Vendor:    req.Vendor,
		Model:     req.Model,
		Client:    req.Client,
		TokenHash: hashToken(token),
		Issued:    r.now().UTC(),
	}
	if req.Tier == Curator {
		ttl := r.CuratorTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		cred.Expires = cred.Issued.Add(ttl)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.credentials {
		if !c.Revoked && c.Alias == cred.Alias && c.Device == cred.Device {
			return Credential{}, "", fmt.Errorf("%w: a credential for this alias and device exists", ErrInvalid)
		}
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
	if !ok {
		return Caller{}, ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(c.TokenHash)) != 1 {
		return Caller{}, ErrUnauthenticated
	}
	if c.Revoked {
		return Caller{}, ErrRevoked
	}
	if !c.Expires.IsZero() && !r.now().Before(c.Expires) {
		return Caller{}, ErrExpired
	}
	return Caller{CredentialID: c.ID, Alias: c.Alias, Tier: c.Tier, Expires: c.Expires}, nil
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
		}
	}
	return nil
}
