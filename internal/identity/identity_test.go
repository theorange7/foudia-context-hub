package identity

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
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

// A file in trash is no easier to reach than it was at the path it came
// from.
func TestResolveTrash(t *testing.T) {
	space := Grant{Space: "home", Access: Write}
	on := func(path string, access Access) Grant { return Grant{Space: "home", Path: path, Access: access} }
	const trashed = "trash/projects/tax/a.md"
	tests := []struct {
		name   string
		grants []Grant
		path   string
		want   Access
	}{
		{"a space grant reaches trash", []Grant{space}, trashed, Write},
		{"a closed folder stays closed", []Grant{space, on("projects/tax/", None)}, trashed, None},
		{"a closed file stays closed", []Grant{space, on("projects/tax/a.md", None)}, trashed, None},
		{"a read-only folder stays read-only", []Grant{space, on("projects/tax/", Read)}, trashed, Read},
		{"another folder is not affected", []Grant{space, on("projects/tax/", None)}, "trash/projects/garden/a.md", Write},
		{"trash inside trash", []Grant{space, on("projects/tax/", None)}, "trash/" + trashed, None},
		{"a closed trash stays closed", []Grant{space, on("trash/", None)}, trashed, None},
		{"a closed folder of trash inside trash", []Grant{space, on("trash/projects/tax/", None)}, "trash/" + trashed, None},
		{"a trash grant alone opens nothing", []Grant{on("trash/", Read)}, trashed, None},
		{"a folder grant alone does not reach trash", []Grant{on("projects/tax/", Read)}, trashed, None},
		{"a folder named trash elsewhere is ordinary", []Grant{space, on("projects/tax/", None)}, "projects/garden/" + trashed, Write},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Resolve(tt.grants, "home", tt.path); got != tt.want {
				t.Errorf("Resolve(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestReaches(t *testing.T) {
	on := func(path string, access Access) Grant { return Grant{Space: "home", Path: path, Access: access} }
	closed := []Grant{on("", Read), on("projects/secret/", None)}
	narrow := []Grant{on("projects/garden/notes/", Write)}
	file := []Grant{on("projects/garden/plan.md", Read)}
	tests := []struct {
		name   string
		grants []Grant
		prefix string
		want   bool
	}{
		{"no grants", nil, "", false},
		{"a none grant only", []Grant{on("", None)}, "", false},
		{"another space", []Grant{{Space: "work", Access: Read}}, "", false},
		{"a space grant, the space", closed, "", true},
		{"a space grant, a folder", closed, "projects/garden/", true},
		{"a space grant, trash", closed, "trash/", true},
		{"a space grant, the parent of a closed folder", closed, "projects/", true},
		{"a closed folder", closed, "projects/secret/", false},
		{"below a closed folder", closed, "projects/secret/notes/", false},
		{"a file in a closed folder", closed, "projects/secret/plan.md", false},
		{"a closed folder in trash", closed, "trash/projects/secret/", false},
		{"a closed folder in trash inside trash", closed, "trash/trash/projects/secret/", false},
		{"an open file in a closed folder", append(closed[:2:2], on("projects/secret/open.md", Read)), "projects/secret/", true},
		{"a folder grant, the space", narrow, "", true},
		{"a folder grant, its parent", narrow, "projects/garden/", true},
		{"a folder grant, below it", narrow, "projects/garden/notes/old/", true},
		{"a folder grant, a sibling", narrow, "projects/garden/claims/", false},
		{"a folder grant, trash", narrow, "trash/", false},
		{"a file grant, its folder", file, "projects/garden/", true},
		{"a file grant, the file", file, "projects/garden/plan.md", true},
		{"a file grant, another file", file, "projects/garden/brief.md", false},
		{"a trash grant alone, the space", []Grant{on("trash/", Read)}, "", false},
		{"a trash grant alone, trash", []Grant{on("trash/", Read)}, "trash/", false},
		{"a trash and a folder grant, trash", append(narrow[:1:1], on("trash/", Read)), "trash/", true},
		{"a trash and a folder grant, trash above the folder", append(narrow[:1:1], on("trash/", Read)), "trash/projects/garden/", true},
		{"a trash and a folder grant, a sibling in trash", append(narrow[:1:1], on("trash/", Read)), "trash/projects/tax/", false},
		{"a grant in trash on an open space", []Grant{on("", Read), on("trash/", None), on("trash/projects/garden/", Read)}, "trash/", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Reaches(tt.grants, "home", tt.prefix); got != tt.want {
				t.Errorf("Reaches(%q) = %v, want %v", tt.prefix, got, tt.want)
			}
		})
	}
}

// Reaches must agree with Resolve on every path below the prefix.
func TestReachesAgreesWithResolve(t *testing.T) {
	folders := []string{"", "a/", "a/b/", "c/", "trash/", "trash/a/", "trash/a/b/", "trash/trash/", "trash/trash/a/"}
	granted := append(folders[:len(folders):len(folders)], "a/x.md", "a/b/x.md", "trash/a/x.md")
	// Paths enough that each folder holds one that no grant names.
	var files []string
	for _, dir := range append(folders[:len(folders):len(folders)], "trash/c/", "trash/trash/a/b/", "trash/trash/c/") {
		files = append(files, dir+"x.md", dir+"y.md")
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20_000 {
		var grants []Grant
		for _, i := range rng.Perm(len(granted))[:rng.IntN(5)] {
			grants = append(grants, Grant{Space: "home", Path: granted[i], Access: Access(rng.IntN(3))})
		}
		for _, prefix := range folders {
			want := false
			for _, f := range files {
				want = want || strings.HasPrefix(f, prefix) && Resolve(grants, "home", f) >= Read
			}
			if got := Reaches(grants, "home", prefix); got != want {
				t.Fatalf("Reaches(%v, %q) = %v, and Resolve says %v", grants, prefix, got, want)
			}
		}
	}
}

func TestAccessMatrix(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry(memory.New("instance"), nil)
	enrol := func(alias string, curator bool, grants ...Grant) Caller {
		t.Helper()
		c, _, err := r.Enrol(ctx, EnrolRequest{Alias: alias, Curator: curator, Grants: grants})
		if err != nil {
			t.Fatalf("enrol %s: %v", alias, err)
		}
		return Caller{CredentialID: c.ID, Alias: c.Alias, Curator: c.Curator}
	}
	reader := enrol("reader-one", false, Grant{Space: "home", Access: Read})
	writer := enrol("writer-one", false, Grant{Space: "home", Path: "projects/garden/", Access: Write}, Grant{Space: "home", Access: Read})
	curator := enrol("curator-one", true)
	stranger := enrol("stranger", false)

	tests := []struct {
		name   string
		caller Caller
		space  string
		path   string
		need   Access
		want   error
	}{
		{"reader reads in scope", reader, "home", "inbox/a.md", Read, nil},
		{"reader cannot write", reader, "home", "inbox/a.md", Write, ErrDeniedScope},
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
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Curator: true, Grants: []Grant{{Space: "home", Access: Write}}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a curator with a grant: err = %v, want ErrInvalid", err)
	}
	for _, device := range []string{" laptop", "lap\ntop", strings.Repeat("x", 61)} {
		if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Device: device}); !errors.Is(err, ErrInvalid) {
			t.Errorf("the device %q: err = %v, want ErrInvalid", device, err)
		}
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a second credential for one alias and device: err = %v, want ErrInvalid", err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Device: "laptop"}); err != nil {
		t.Errorf("the same alias on another device: %v", err)
	}
}

func TestRevokeAppliesToTheNextRequestOnly(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry(memory.New("instance"), nil)
	a, tokenA, _ := r.Enrol(ctx, EnrolRequest{Alias: "agent-a"})
	_, tokenB, _ := r.Enrol(ctx, EnrolRequest{Alias: "agent-b"})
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
	_, token, err := r.Enrol(ctx, EnrolRequest{Alias: "curator-one", Curator: true})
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

func TestSignInCredential(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	store := memory.New("instance")
	r := NewRegistry(store, func() time.Time { return now })
	keeper, token, err := r.Enrol(ctx, EnrolRequest{Alias: "keeper", Curator: true, SignIn: true})
	if err != nil || token != "" || !keeper.Expires.IsZero() {
		t.Fatalf("enrol = %+v, token %q, %v: want no token and no expiry", keeper, token, err)
	}
	scribe, _, _ := r.Enrol(ctx, EnrolRequest{Alias: "scribe", SignIn: true})
	headless, _, _ := r.Enrol(ctx, EnrolRequest{Alias: "headless"})

	// No bearer token reaches it, whatever the secret.
	for _, tok := range []string{"hub_" + keeper.ID + "_", "hub_" + keeper.ID + "_x"} {
		if _, err := r.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate(%q) = %v", tok, err)
		}
	}
	if _, err := r.SignInCaller(headless.ID); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a bearer credential took a sign-in: %v", err)
	}
	now = now.Add(48 * time.Hour)
	reloaded := NewRegistry(store, func() time.Time { return now })
	if err := reloaded.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.SignInChoices(true); len(got) != 1 || got[0].Alias != "keeper" {
		t.Errorf("curator choices = %+v", got)
	}
	if got := reloaded.SignInChoices(false); len(got) != 1 || got[0].Alias != "scribe" {
		t.Errorf("agent choices = %+v", got)
	}
	if err := reloaded.Authorise(ctx, Caller{CredentialID: keeper.ID}, "home", "a.md", Write); err != nil {
		t.Errorf("the curator, two days on: %v", err)
	}
	if err := reloaded.Revoke(ctx, scribe.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.SignInCaller(scribe.ID); !errors.Is(err, ErrRevoked) {
		t.Errorf("after revoke: %v", err)
	}
	if got := reloaded.SignInChoices(false); len(got) != 0 {
		t.Errorf("a revoked credential is offered: %+v", got)
	}
}

// An earlier hub stored a tier with each credential. Nobody's access changes
// when this one reads it, and the owner can then give a former reader more.
func TestAccessStaysOnUpgrade(t *testing.T) {
	ctx := context.Background()
	store := memory.New("instance")
	for id, body := range map[string]string{
		"aaaaaaaaaaaaaaaa": `{"id":"aaaaaaaaaaaaaaaa","alias":"reads","tier":"reader","grants":[{"space":"home","path":"","access":1},{"space":"home","path":"inbox/","access":2}],"issued":"2026-12-01T00:00:00Z","revoked":false}`,
		"bbbbbbbbbbbbbbbb": `{"id":"bbbbbbbbbbbbbbbb","alias":"writes","tier":"writer","grants":[{"space":"home","path":"","access":2},{"space":"home","path":"projects/tax/","access":0}],"issued":"2026-12-01T00:00:00Z","revoked":false}`,
		"cccccccccccccccc": `{"id":"cccccccccccccccc","alias":"curates","tier":"curator","grants":[],"sign_in":true,"issued":"2026-12-01T00:00:00Z","revoked":false}`,
	} {
		if _, err := store.Write(ctx, credentialPrefix+id+".json", []byte(body), storage.IfAbsent()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(r *Registry, id, path string, need Access, want error) {
		t.Helper()
		if err := r.Authorise(ctx, Caller{CredentialID: id}, "home", path, need); !errors.Is(err, want) {
			t.Errorf("%s asks for %s on %q: %v, want %v", id[:1], need, path, err, want)
		}
	}
	r := NewRegistry(store, nil)
	for range 2 {
		if err := r.Load(ctx); err != nil {
			t.Fatal(err)
		}
		check(r, "aaaaaaaaaaaaaaaa", "inbox/a.md", Read, nil)
		check(r, "aaaaaaaaaaaaaaaa", "inbox/a.md", Write, ErrDeniedScope)
		check(r, "bbbbbbbbbbbbbbbb", "inbox/a.md", Write, nil)
		check(r, "bbbbbbbbbbbbbbbb", "projects/tax/a.md", Read, ErrDeniedScope)
		check(r, "cccccccccccccccc", "projects/tax/a.md", Write, nil)
		if got := r.SignInChoices(true); len(got) != 1 || !got[0].Curator {
			t.Errorf("curators on offer = %+v", got)
		}
		// Saving one again, without a tier, keeps it as it was.
		for id, alias := range map[string]string{"aaaaaaaaaaaaaaaa": "reads", "bbbbbbbbbbbbbbbb": "writes", "cccccccccccccccc": "curates"} {
			if err := r.Relabel(ctx, id, alias, "laptop"); err != nil {
				t.Fatal(err)
			}
		}
		r = NewRegistry(store, nil)
	}
	if err := r.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.SetGrant(ctx, "aaaaaaaaaaaaaaaa", Grant{Space: "home", Path: "inbox/", Access: Write}); err != nil {
		t.Fatal(err)
	}
	r = NewRegistry(store, nil)
	if err := r.Load(ctx); err != nil {
		t.Fatal(err)
	}
	check(r, "aaaaaaaaaaaaaaaa", "inbox/a.md", Write, nil)
}

func TestRelabel(t *testing.T) {
	ctx := context.Background()
	store := memory.New("instance")
	r := NewRegistry(store, nil)
	a, token, err := r.Enrol(ctx, EnrolRequest{Alias: "scribe", Device: "laptop", Grants: []Grant{{Space: "home", Access: Write}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enrol(ctx, EnrolRequest{Alias: "chat"}); err != nil {
		t.Fatal(err)
	}
	r.Observe(ctx, Caller{CredentialID: a.ID, Alias: "scribe"}, "192.0.2.1", "example/1")
	for _, bad := range [][2]string{{"owner", ""}, {"Bad Name", ""}, {"chat", ""}} {
		if err := r.Relabel(ctx, a.ID, bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("Relabel to %v: %v, want ErrInvalid", bad, err)
		}
	}
	for _, to := range []string{"chat", "helper", "chat", "scribe", "helper"} {
		if err := r.Relabel(ctx, a.ID, to, "laptop"); err != nil {
			t.Fatal(err)
		}
	}
	again := NewRegistry(store, nil)
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for _, reg := range []*Registry{r, again} {
		c, err := reg.Authenticate(ctx, token)
		if err != nil || c.Alias != "helper" || c.Device != "laptop" {
			t.Errorf("the caller is %+v, %v", c, err)
		}
		if err := reg.Authorise(ctx, c, "home", "a.md", Write); err != nil {
			t.Errorf("a renamed credential lost its access: %v", err)
		}
		if got, _ := reg.Find(a.ID); !slices.Equal(got.Former, []string{"chat", "scribe"}) {
			t.Errorf("earlier names = %v", got.Former)
		}
	}
	if got := r.Connections(ctx); len(got) != 1 || got[0].Alias != "helper" || got[0].Device != "laptop" {
		t.Errorf("connections = %+v", got)
	}
	if err := r.Revoke(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.Relabel(ctx, a.ID, "gone", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("relabel a revoked credential: %v", err)
	}
}

func TestExtent(t *testing.T) {
	whole := func(a Access) Grant { return Grant{Space: "home", Access: a} }
	at := func(p string, a Access) Grant { return Grant{Space: "home", Path: p, Access: a} }
	for name, tt := range map[string]struct {
		grants []Grant
		want   string
	}{
		"nothing":                   {nil, ""},
		"another space":             {[]Grant{{Space: "work", Access: Write}}, ""},
		"none":                      {[]Grant{whole(None), at("a/", None)}, ""},
		"read":                      {[]Grant{whole(Read)}, "read"},
		"write, and said again":     {[]Grant{whole(Write), at("a/", Write)}, "write"},
		"a folder closed":           {[]Grant{whole(Write), at("a/", None)}, "partial"},
		"a folder opened to write":  {[]Grant{whole(Read), at("a/", Write)}, "partial"},
		"one file only":             {[]Grant{at("a/b.md", Read)}, "partial"},
		"one file, the rest closed": {[]Grant{whole(None), at("a/b.md", Write)}, "partial"},
	} {
		if got := Extent(tt.grants, "home"); got != tt.want {
			t.Errorf("%s: Extent = %q, want %q", name, got, tt.want)
		}
	}
}
