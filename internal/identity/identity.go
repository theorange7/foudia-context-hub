// Package identity is the hub's identity and access service. It has five
// jobs: enrol, authenticate, authorise, observe and revoke.
package identity

import (
	"context"
	"errors"
	"time"
)

// Tier is the level a credential acts at.
type Tier string

const (
	Reader  Tier = "reader"
	Writer  Tier = "writer"
	Curator Tier = "curator"
)

// Access is what a grant allows. Write includes read.
type Access int

const (
	None Access = iota
	Read
	Write
)

func (a Access) String() string {
	switch a {
	case Read:
		return "read"
	case Write:
		return "write"
	}
	return "none"
}

// Grant sets an access level on a space, a folder or a file. An empty Path
// means the whole space. A Path that ends in "/" is a folder.
type Grant struct {
	Space  string `json:"space"`
	Path   string `json:"path"`
	Access Access `json:"access"`
}

// Credential is one agent, optionally on one device, in one tier.
//
// Vendor, Model, Client and Device are registry fields. They are reachable
// only through the admin path and never appear in an MCP response.
type Credential struct {
	ID     string  `json:"id"`
	Alias  string  `json:"alias"`
	Tier   Tier    `json:"tier"`
	Grants []Grant `json:"grants"`
	Device string  `json:"device,omitempty"`
	Vendor string  `json:"vendor,omitempty"`
	Model  string  `json:"model,omitempty"`
	Client string  `json:"client,omitempty"`
	// SignIn means a client binds to the credential through a browser
	// sign-in. Such a credential has no bearer token of its own.
	SignIn    bool      `json:"sign_in,omitempty"`
	TokenHash string    `json:"token_hash,omitempty"`
	Issued    time.Time `json:"issued"`
	// Expires is when the credential stops working. Zero means it does not
	// expire. A curator's bearer token always has an expiry. A curator that
	// signs in does not expire, and each of its sign-ins does.
	Expires time.Time `json:"expires,omitzero"`
	Revoked bool      `json:"revoked"`
}

// Caller is what the rest of the hub knows about an authenticated request.
// It carries the alias and nothing from the registry.
type Caller struct {
	CredentialID string
	Alias        string
	Tier         Tier
	// Expires is when the credential or its sign-in stops working, or zero.
	Expires time.Time
}

// GrantHolder names a grant and the alias that holds it.
type GrantHolder struct {
	Alias string
	Grant Grant
}

// Connection is an observed fact about a credential's use.
type Connection struct {
	CredentialID string    `json:"credential"`
	Alias        string    `json:"alias"`
	Address      string    `json:"address"`
	ClientName   string    `json:"client_name,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

// EnrolRequest describes a credential to create.
type EnrolRequest struct {
	Alias  string
	Tier   Tier
	Grants []Grant
	Device string
	Vendor string
	Model  string
	Client string
	// SignIn issues no bearer token. A client binds by signing in.
	SignIn bool
}

var (
	// ErrUnauthenticated means the token is missing, unknown or malformed.
	ErrUnauthenticated = errors.New("identity: unauthenticated")
	// ErrRevoked means the token belongs to a revoked credential.
	ErrRevoked = errors.New("identity: credential revoked")
	// ErrExpired means the credential's sign-in has run out.
	ErrExpired = errors.New("identity: credential expired")
	// ErrDeniedTier means the caller's tier does not allow the action.
	ErrDeniedTier = errors.New("identity: denied for tier")
	// ErrDeniedScope means no grant gives the caller the access it needs.
	ErrDeniedScope = errors.New("identity: denied for scope")
	// ErrInvalid means an enrolment or grant breaks a rule.
	ErrInvalid = errors.New("identity: invalid request")
)

// Service is the identity and access service.
type Service interface {
	// Enrol creates a credential and returns its bearer token. The token is
	// shown once and stored hashed. A sign-in credential has none.
	Enrol(ctx context.Context, req EnrolRequest) (Credential, string, error)
	// Authenticate resolves a bearer token to a caller. Beside ErrRevoked and
	// ErrExpired it names the caller, for the record and the alert only.
	Authenticate(ctx context.Context, token string) (Caller, error)
	// Authorise checks tier and scope for one call. Path is relative to the
	// space, and empty for the space itself.
	Authorise(ctx context.Context, c Caller, space, path string, need Access) error
	// Observe records that a credential was used from an address.
	Observe(ctx context.Context, c Caller, address, clientName string)
	// Connections lists what has connected.
	Connections(ctx context.Context) []Connection
	// GrantsUnder lists the grants on a path or on anything below it. The
	// hub reports them when a path moves.
	GrantsUnder(ctx context.Context, space, path string) []GrantHolder
	// Revoke disables one credential from its next request on.
	Revoke(ctx context.Context, credentialID string) error
}

// Resolve returns the access a set of grants gives on a path in a space.
// The most specific matching grant wins, and no grant means no access.
func Resolve(grants []Grant, space, path string) Access {
	best := -1
	access := None
	for _, g := range grants {
		if g.Space != space || !covers(g.Path, path) {
			continue
		}
		if len(g.Path) > best {
			best = len(g.Path)
			access = g.Access
		}
	}
	return access
}

// covers reports whether a grant on grantPath applies to path.
func covers(grantPath, path string) bool {
	switch {
	case grantPath == "":
		return true
	case grantPath[len(grantPath)-1] == '/':
		return len(path) >= len(grantPath) && path[:len(grantPath)] == grantPath
	default:
		return path == grantPath
	}
}
