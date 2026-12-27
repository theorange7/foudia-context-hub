package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestResolveMostSpecificGrantWins(t *testing.T) {
	grants := []Grant{
		{Space: "home", Path: "", Access: Read},
		{Space: "home", Path: "projects/garden/", Access: Write},
		{Space: "home", Path: "projects/garden/brief.md", Access: Read},
		{Space: "home", Path: "projects/tax/", Access: None},
	}
	tests := []struct {
		name  string
		space string
		path  string
		want  Access
	}{
		{"space grant covers the space", "home", "", Read},
		{"space grant covers any file", "home", "inbox/a.md", Read},
		{"folder grant beats space grant", "home", "projects/garden/notes/a.md", Write},
		{"file grant beats folder grant", "home", "projects/garden/brief.md", Read},
		{"a none grant on a folder removes access", "home", "projects/tax/2026.md", None},
		{"a folder grant does not match a sibling with the same stem", "home", "projects/gardening/a.md", Read},
		{"no grant on another space means no access", "work", "inbox/a.md", None},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Resolve(grants, tt.space, tt.path); got != tt.want {
				t.Errorf("Resolve(%q, %q) = %v, want %v", tt.space, tt.path, got, tt.want)
			}
		})
	}
}

func TestTierAndScopeMatrix(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry(memory.New("instance"), nil)
	enrol := func(alias string, tier Tier, grants ...Grant) Caller {
		t.Helper()
		c, _, err := r.Enrol(ctx, EnrolRequest{Alias: alias, Tier: tier, Grants: grants})
		if err != nil {
			t.Fatalf("enrol %s: %v", alias, err)
		}
		return Caller{CredentialID: c.ID, Alias: c.Alias, Tier: c.Tier}
	}
	reader := enrol("reader-one", Reader, Grant{Space: "home", Access: Read})
	writer := enrol("writer-one", Writer, Grant{Space: "home", Path: "projects/garden/", Access: Write}, Grant{Space: "home", Access: Read})
	curator := enrol("curator-one", Curator)
	stranger := enrol("stranger", Writer)

	tests := []struct {
		name   string
		caller Caller
		space  string
		path   string
		need   Access
		want   error
	}{
		{"reader reads in scope", reader, "home", "inbox/a.md", Read, nil},
		{"reader cannot write", reader, "home", "inbox/a.md", Write, ErrDeniedTier},
		{"reader cannot read another space", reader, "work", "", Read, ErrDeniedScope},
		{"writer writes where granted", writer, "home", "projects/garden/notes/a.md", Write, nil},
		{"writer reads where granted read", writer, "home", "inbox/a.md", Read, nil},
		{"writer cannot write where granted read", writer, "home", "inbox/a.md", Write, ErrDeniedScope},
		{"writer with no grant reads nothing", stranger, "home", "", Read, ErrDeniedScope},
		{"curator writes anywhere", curator, "work", "anything.md", Write, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := r.Authorise(ctx, tt.caller, tt.space, tt.path, tt.need)
			if !errors.Is(err, tt.want) {
				t.Errorf("Authorise = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEnrolRules(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry(memory.New("instance"), nil)
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Tier: Reader, Grants: []Grant{{Space: "home", Access: Write}}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a reader with a write grant: err = %v, want ErrInvalid", err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Tier: Writer}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Tier: Writer}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a second credential for one alias and device: err = %v, want ErrInvalid", err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Tier: Writer, Device: "laptop"}); err != nil {
		t.Errorf("the same alias on another device: %v", err)
	}
}

func TestRevokeAppliesToTheNextRequestOnly(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry(memory.New("instance"), nil)
	a, tokenA, _ := r.Enrol(ctx, EnrolRequest{Alias: "agent-a", Tier: Writer})
	_, tokenB, _ := r.Enrol(ctx, EnrolRequest{Alias: "agent-b", Tier: Writer})
	if _, err := r.Authenticate(ctx, tokenA); err != nil {
		t.Fatal(err)
	}
	if err := r.Revoke(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Authenticate(ctx, tokenA); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked token: err = %v, want ErrRevoked", err)
	}
	if _, err := r.Authenticate(ctx, tokenB); err != nil {
		t.Errorf("the other credential stopped working: %v", err)
	}
	if _, err := r.Authenticate(ctx, "hub_nope_nope"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("unknown token: err = %v, want ErrUnauthenticated", err)
	}
}

func TestCuratorSignInExpiresAfterOneHour(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	r := NewRegistry(memory.New("instance"), func() time.Time { return clock })
	_, token, err := r.Enrol(ctx, EnrolRequest{Alias: "curator-one", Tier: Curator})
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(59 * time.Minute)
	caller, err := r.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("at 59 minutes: %v", err)
	}
	clock = clock.Add(time.Minute)
	if _, err := r.Authenticate(ctx, token); !errors.Is(err, ErrExpired) {
		t.Errorf("at one hour: err = %v, want ErrExpired", err)
	}
	if err := r.Authorise(ctx, caller, "home", "", Read); !errors.Is(err, ErrExpired) {
		t.Errorf("a call on an expired sign-in: err = %v, want ErrExpired", err)
	}
}
