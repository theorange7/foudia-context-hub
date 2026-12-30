// Package admin is the owner's path into a running hub. The hub serves it on
// a Unix socket in its config directory, and never on the public address.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/plan"
	"github.com/theorange7/foudia-context-hub/internal/server"
)

// Request is the body of every admin call. Each command reads the fields it
// needs.
type Request struct {
	// DryRun checks the request against the hub's live state and returns
	// the plan without carrying it out.
	DryRun bool `json:"dry_run,omitempty"`

	Alias   string  `json:"alias,omitempty"`
	Curator bool    `json:"curator,omitempty"`
	Grants  []Grant `json:"grants,omitempty"`
	Device  string  `json:"device,omitempty"`
	Vendor  string  `json:"vendor,omitempty"`
	Model   string  `json:"model,omitempty"`
	Client  string  `json:"client,omitempty"`
	// SignIn enrols a credential with no bearer token.
	SignIn bool `json:"sign_in,omitempty"`

	// App is the ID of an app's sign-in.
	App string `json:"app,omitempty"`

	// Credential is an ID, or an alias that one live credential holds. A
	// rename takes an alias that several hold.
	Credential string `json:"credential,omitempty"`
	// Remove takes the grant away instead of setting it.
	Remove bool `json:"remove,omitempty"`

	Space       string `json:"space,omitempty"`
	Description string `json:"description,omitempty"`
	Path        string `json:"path,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	WriteID     string `json:"write_id,omitempty"`

	// Kind limits an alert test to one alert.
	Kind string `json:"kind,omitempty"`
}

// Grant is a grant as text.
type Grant struct {
	Space  string `json:"space"`
	Path   string `json:"path"`
	Access string `json:"access"`
}

// Response is the answer to every admin call.
type Response struct {
	Plan   *plan.Plan      `json:"plan,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Credential is a credential as hubctl shows it.
type Credential struct {
	ID      string     `json:"id"`
	Alias   string     `json:"alias"`
	Former  []string   `json:"former,omitempty"`
	Curator bool       `json:"curator,omitempty"`
	State   string     `json:"state"`
	Grants  []Grant    `json:"grants"`
	Device  string     `json:"device,omitempty"`
	Vendor  string     `json:"vendor,omitempty"`
	Model   string     `json:"model,omitempty"`
	Client  string     `json:"client,omitempty"`
	SignIn  bool       `json:"sign_in,omitempty"`
	Issued  time.Time  `json:"issued"`
	Expires *time.Time `json:"expires,omitempty"`
}

// Enrolled is the result of enrol. The token is shown once, and is empty
// for a credential that clients sign in to.
type Enrolled struct {
	Credential Credential `json:"credential"`
	Token      string     `json:"token,omitempty"`
	Endpoint   string     `json:"endpoint"`
}

// App is an app that is connected through a sign-in, and the entry it uses.
type App struct {
	oauth.App
	Alias  string `json:"alias"`
	Device string `json:"device,omitempty"`
}

// Space is a space and what the owner says it is for.
type Space struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Closed is when the space was closed. An open space has none.
	Closed *time.Time `json:"closed,omitempty"`
	// Container is where a closed space keeps its files.
	Container string `json:"container,omitempty"`
	// Spare says that a closed space was made from a spare.
	Spare bool `json:"spare,omitempty"`
}

// Overview is everything the owner's page shows, in one answer.
type Overview struct {
	Status      Status                `json:"status"`
	Spaces      []Space               `json:"spaces"`
	Closed      []Space               `json:"closed"`
	Spares      int                   `json:"spares"`
	Credentials []Credential          `json:"credentials"`
	Apps        []App                 `json:"apps"`
	Connections []identity.Connection `json:"connections"`
}

// Access is what a credential may do at a path.
type Access struct {
	Space  string `json:"space"`
	Path   string `json:"path,omitempty"`
	Access string `json:"access"`
	// Mixed says that something below the folder has other access.
	Mixed bool `json:"mixed,omitempty"`
}

// State is one state a file has held.
type State struct {
	Fingerprint string    `json:"fingerprint,omitempty"`
	Alias       string    `json:"alias"`
	Time        time.Time `json:"time"`
	Event       string    `json:"event"`
}

// Status is the hub's own state.
type Status struct {
	Instance    string   `json:"instance"`
	Version     string   `json:"version"`
	Paused      bool     `json:"paused"`
	Spaces      []string `json:"spaces"`
	Credentials int      `json:"live_credentials"`
}

// AlertTester sends one test alert and reports whether it arrived.
type AlertTester interface {
	Test(ctx context.Context, k alert.Kind) error
}

// Options configures the admin path.
type Options struct {
	Instance string
	Version  string
	Hub      *server.Hub
	Registry *identity.Registry
	Alerts   AlertTester
	Now      func() time.Time
}

type admin struct{ Options }

// refusal is an error the owner caused, as against a failure.
type refusal struct{ error }

func refuse(format string, args ...any) error { return refusal{fmt.Errorf(format, args...)} }

// command returns its plan and the function that carries the plan out. The
// function is nil for a command that only reads.
type command func(ctx context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error)

// Handler serves the admin commands at /v1/<command>.
func Handler(opts Options) http.Handler {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	a := &admin{opts}
	mux := http.NewServeMux()
	for name, cmd := range map[string]command{
		"status": a.status, "overview": a.overview, "access": a.access, "enrol": a.enrol, "credentials": a.credentials, "grant": a.grant, "revoke": a.revoke,
		"rename": a.rename, "device": a.device, "apps": a.apps, "spaces": a.spaces, "describe": a.describe, "space-use": a.useSpare, "space-close": a.closeSpace, "space-reopen": a.reopenSpace, "disconnect": a.disconnect,
		"connections": a.connections, "pause": a.pause(true), "resume": a.pause(false),
		"history": a.history, "restore": a.restore, "purge": a.purge, "alert-test": a.alertTest,
	} {
		mux.HandleFunc("POST /v1/"+name, func(w http.ResponseWriter, r *http.Request) { serve(w, r, cmd) })
	}
	return mux
}

func serve(w http.ResponseWriter, r *http.Request, cmd command) {
	var req Request
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		reply(w, http.StatusBadRequest, Response{Error: "the request does not parse: " + err.Error()})
		return
	}
	p, run, err := cmd(r.Context(), req)
	var result any
	if err == nil && run != nil && (!req.DryRun || p == nil) {
		// The change outlives a hubctl that is interrupted.
		result, err = run(context.WithoutCancel(r.Context()))
	}
	if err != nil {
		status := http.StatusInternalServerError
		var ref refusal
		switch {
		case errors.As(err, &ref), errors.Is(err, identity.ErrInvalid), errors.Is(err, oauth.ErrNoApp), errors.Is(err, server.ErrSpace), errors.Is(err, notebook.ErrInvalid),
			errors.Is(err, notebook.ErrNotFound), errors.Is(err, notebook.ErrRule), errors.Is(err, notebook.ErrBadPath):
			status = http.StatusUnprocessableEntity
		}
		reply(w, status, Response{Error: err.Error()})
		return
	}
	resp := Response{Plan: p}
	if result != nil {
		if resp.Result, err = json.Marshal(result); err != nil {
			reply(w, http.StatusInternalServerError, Response{Error: err.Error()})
			return
		}
	}
	reply(w, http.StatusOK, resp)
}

func reply(w http.ResponseWriter, status int, resp Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// view wraps a read-only command. It has no plan.
func view(fn func(ctx context.Context) (any, error)) (*plan.Plan, func(context.Context) (any, error), error) {
	return nil, fn, nil
}

func (a *admin) status(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(context.Context) (any, error) { return a.showStatus(), nil })
}

func (a *admin) showStatus() Status {
	live := 0
	for _, c := range a.Registry.Credentials() {
		if a.state(c) == "live" {
			live++
		}
	}
	return Status{Instance: a.Instance, Version: a.Version, Paused: a.Hub.Paused(), Spaces: a.Hub.SpaceSlugs(), Credentials: live}
}

func (a *admin) overview(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(ctx context.Context) (any, error) {
		return Overview{
			Status: a.showStatus(), Spaces: a.listSpaces(), Closed: a.listClosed(), Spares: len(a.Hub.Spares()), Credentials: a.listCredentials(),
			Apps: a.listApps(), Connections: append([]identity.Connection{}, a.Registry.Connections(ctx)...),
		}, nil
	})
}

// access answers from the grants alone, as the hub does on each request.
func (a *admin) access(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	cred, err := a.Registry.Find(r.Credential)
	if err != nil {
		return nil, nil, err
	}
	g, err := a.parseGrant(Grant{Space: r.Space, Path: r.Path, Access: "none"})
	if err != nil {
		return nil, nil, err
	}
	return view(func(context.Context) (any, error) {
		out := Access{Space: g.Space, Path: g.Path}
		here := identity.Resolve(cred.Grants, g.Space, g.Path)
		switch {
		case a.state(cred) != "live":
			here = identity.None
		case cred.Curator:
			here = identity.Write
		case g.Path == "" || strings.HasSuffix(g.Path, "/"):
			for _, have := range cred.Grants {
				if have.Space == g.Space && strings.HasPrefix(have.Path, g.Path) && have.Access != here {
					out.Mixed = true
				}
			}
		}
		out.Access = here.String()
		return out, nil
	})
}

func (a *admin) state(c identity.Credential) string {
	switch {
	case c.Revoked:
		return "revoked"
	case !c.Expires.IsZero() && !a.Now().Before(c.Expires):
		return "expired"
	}
	return "live"
}

func (a *admin) show(c identity.Credential) Credential {
	out := Credential{
		ID: c.ID, Alias: c.Alias, Former: c.Former, Curator: c.Curator, State: a.state(c), Grants: []Grant{},
		Device: c.Device, Vendor: c.Vendor, Model: c.Model, Client: c.Client, SignIn: c.SignIn, Issued: c.Issued,
	}
	for _, g := range c.Grants {
		out.Grants = append(out.Grants, Grant{Space: g.Space, Path: g.Path, Access: g.Access.String()})
	}
	if !c.Expires.IsZero() {
		out.Expires = &c.Expires
	}
	return out
}

// parseGrant checks a grant against the hub's spaces and normalises its
// path. A path without the .md suffix is a folder.
func (a *admin) parseGrant(g Grant) (identity.Grant, error) {
	if _, ok := a.Hub.Space(g.Space); !ok {
		return identity.Grant{}, refuse("there is no space named %q. The spaces are %s", g.Space, strings.Join(a.Hub.SpaceSlugs(), ", "))
	}
	path, err := notebook.CleanPrefix(g.Path)
	if err != nil {
		return identity.Grant{}, refuse("%q is not a path inside a space", g.Path)
	}
	out := identity.Grant{Space: g.Space, Path: path}
	switch g.Access {
	case "none":
	case "read":
		out.Access = identity.Read
	case "write":
		out.Access = identity.Write
	default:
		return identity.Grant{}, refuse("access must be none, read or write")
	}
	return out, nil
}

func describe(g identity.Grant) string {
	where := "the whole space " + g.Space
	if g.Path != "" {
		where = g.Space + ":" + g.Path
	}
	return g.Access.String() + " on " + where
}

func (a *admin) enrol(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	req := identity.EnrolRequest{Alias: r.Alias, Curator: r.Curator, Device: r.Device, Vendor: r.Vendor, Model: r.Model, Client: r.Client, SignIn: r.SignIn}
	for _, g := range r.Grants {
		parsed, err := a.parseGrant(g)
		if err != nil {
			return nil, nil, err
		}
		req.Grants = append(req.Grants, parsed)
	}
	if err := a.Registry.CheckEnrol(req); err != nil {
		return nil, nil, err
	}
	p := plan.New("enrol")
	note := ""
	if r.Device != "" {
		note = "on the device " + r.Device
	}
	what := "issue a credential"
	if r.Curator {
		what = "issue a curator credential, with full access to every space"
	}
	p.Add(what, r.Alias, note)
	for _, g := range req.Grants {
		p.Add("grant", describe(g), "")
	}
	if len(req.Grants) == 0 && !req.Curator {
		p.Add("grant", "nothing", "the credential can reach nothing until you grant it something")
	}
	if r.SignIn {
		p.Add("offer it to clients at sign-in", r.Alias, "it has no bearer token")
	} else {
		p.Add("show the bearer token once", "in the answer", "the hub keeps only its hash")
	}
	return p, func(ctx context.Context) (any, error) {
		cred, token, err := a.Registry.Enrol(ctx, req)
		if err != nil {
			return nil, err
		}
		var grants []string
		if cred.Curator {
			grants = append(grants, "curator")
		}
		for _, g := range cred.Grants {
			grants = append(grants, describe(g))
		}
		if err := a.Hub.RecordEvent(ctx, "credential_issued", cred.ID, cred.Alias, strings.Join(grants, ", ")+onDevice(cred.Device), "ok"); err != nil {
			// An enrolment with no record must not stand.
			_ = a.Registry.Revoke(ctx, cred.ID)
			return nil, fmt.Errorf("the enrolment could not be recorded, so it was revoked: %w", err)
		}
		endpoint := server.AgentPath
		if cred.Curator {
			endpoint = server.CuratorPath
		}
		return Enrolled{Credential: a.show(cred), Token: token, Endpoint: endpoint}, nil
	}, nil
}

func (a *admin) credentials(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(context.Context) (any, error) { return a.listCredentials(), nil })
}

func (a *admin) listCredentials() []Credential {
	out := []Credential{}
	for _, c := range a.Registry.Credentials() {
		out = append(out, a.show(c))
	}
	return out
}

func (a *admin) connections(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(ctx context.Context) (any, error) { return a.Registry.Connections(ctx), nil })
}

// recorded reports a change that landed but could not be written to the
// instance chain.
func recorded(result any, err error) (any, error) {
	if err != nil {
		return nil, fmt.Errorf("the change was made but not recorded in the audit log: %w", err)
	}
	return result, nil
}

func (a *admin) grant(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	cred, err := a.Registry.Find(r.Credential)
	if err != nil {
		return nil, nil, err
	}
	if len(r.Grants) != 1 {
		return nil, nil, refuse("name one space, path and access")
	}
	want := r.Grants[0]
	if r.Remove {
		want.Access = "none"
	}
	g, err := a.parseGrant(want)
	if err != nil {
		return nil, nil, err
	}
	p := plan.New("grant")
	who := cred.Alias + " (" + cred.ID + ")"
	if r.Remove {
		held := false
		for _, have := range cred.Grants {
			if have.Space == g.Space && have.Path == g.Path {
				held, g = true, have
			}
		}
		if !held {
			return nil, nil, refuse("%s has no grant on that path", who)
		}
		p.Add("remove a grant from "+who, describe(g), "applies to its next request")
		return p, func(ctx context.Context) (any, error) {
			if err := a.Registry.RemoveGrant(ctx, cred.ID, g.Space, g.Path); err != nil {
				return nil, err
			}
			return recorded(map[string]string{"credential": cred.ID}, a.Hub.RecordEvent(ctx, "grant_removed", cred.ID, cred.Alias, describe(g), "ok"))
		}, nil
	}
	if err := a.Registry.CheckGrant(cred.ID, g); err != nil {
		return nil, nil, err
	}
	before := identity.Resolve(cred.Grants, g.Space, g.Path)
	p.Add("set a grant for "+who, describe(g), "it has "+before.String()+" there now. Grants on paths below stay as they are. Applies to its next request")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Registry.SetGrant(ctx, cred.ID, g); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"credential": cred.ID}, a.Hub.RecordEvent(ctx, "grant_set", cred.ID, cred.Alias, describe(g), "ok"))
	}, nil
}

func onDevice(device string) string {
	if device == "" {
		return ""
	}
	return " on the device " + device
}

// rename changes the name of an agent, which is every live entry under it,
// or of one entry named by its ID.
func (a *admin) rename(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	var chosen []identity.Credential
	joins := false
	for _, c := range a.Registry.Credentials() {
		if a.state(c) != "live" {
			continue
		}
		if c.ID == r.Credential || c.Alias == r.Credential {
			chosen = append(chosen, c)
		} else if c.Alias == r.Alias {
			joins = true
		}
	}
	if len(chosen) == 0 {
		return nil, nil, refuse("no live credential has the ID or alias %q", r.Credential)
	}
	p := plan.New("rename")
	note := "notes already written keep the old name"
	if joins {
		note += ". An agent of that name exists, and this joins it"
	}
	var changes []identity.Credential
	for _, c := range chosen {
		if err := a.Registry.CheckRelabel(c.ID, r.Alias, c.Device); err != nil {
			return nil, nil, err
		}
		if c.Alias != r.Alias {
			changes = append(changes, c)
			p.Add("rename "+c.Alias+" ("+c.ID+")"+onDevice(c.Device), "to "+r.Alias, note)
		}
	}
	if len(changes) == 0 {
		return p, nil, nil
	}
	return p, func(ctx context.Context) (any, error) {
		for _, c := range changes {
			if err := a.Registry.Relabel(ctx, c.ID, r.Alias, c.Device); err != nil {
				return nil, err
			}
			if err := a.Hub.RecordEvent(ctx, "agent_renamed", c.ID, c.Alias, "to "+r.Alias, "ok"); err != nil {
				return recorded(nil, err)
			}
		}
		return map[string]int{"renamed": len(changes)}, nil
	}, nil
}

func (a *admin) device(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	cred, err := a.Registry.Find(r.Credential)
	if err != nil {
		return nil, nil, err
	}
	if err := a.Registry.CheckRelabel(cred.ID, cred.Alias, r.Device); err != nil {
		return nil, nil, err
	}
	p := plan.New("device")
	if cred.Device == r.Device {
		return p, nil, nil
	}
	label := func(s string) string {
		if s == "" {
			return "no device"
		}
		return s
	}
	change := "from " + label(cred.Device) + " to " + label(r.Device)
	p.Add("change the device label of "+cred.Alias+" ("+cred.ID+")", change, "its access stays the same")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Registry.Relabel(ctx, cred.ID, cred.Alias, r.Device); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"credential": cred.ID}, a.Hub.RecordEvent(ctx, "device_changed", cred.ID, cred.Alias, change, "ok"))
	}, nil
}

func (a *admin) listApps() []App {
	entries := map[string]identity.Credential{}
	for _, c := range a.Registry.Credentials() {
		entries[c.ID] = c
	}
	out := []App{}
	for _, app := range a.Hub.Apps() {
		c := entries[app.Credential]
		out = append(out, App{App: app, Alias: c.Alias, Device: c.Device})
	}
	return out
}

func (a *admin) apps(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(context.Context) (any, error) { return a.listApps(), nil })
}

func (a *admin) disconnect(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	var app App
	for _, have := range a.listApps() {
		if have.ID == r.App {
			app = have
		}
	}
	if app.ID == "" {
		return nil, nil, refuse("no app is connected under the ID %q. Run hubctl apps to list them", r.App)
	}
	p := plan.New("disconnect")
	p.Add("disconnect", app.Name+", which acts as "+app.Alias+onDevice(app.Device), "its next request is refused until you allow it again. The credential and its other apps carry on")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Hub.Disconnect(ctx, app.ID); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"app": app.ID}, a.Hub.RecordEvent(ctx, "app_disconnected", app.Credential, app.Alias, strings.TrimPrefix(app.Client+": "+app.Name, ": "), "ok"))
	}, nil
}

func (a *admin) spaces(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
	return view(func(context.Context) (any, error) { return append(a.listSpaces(), a.listClosed()...), nil })
}

func (a *admin) listSpaces() []Space {
	out := []Space{}
	for _, slug := range a.Hub.SpaceSlugs() {
		out = append(out, Space{Name: slug, Description: a.Hub.Description(slug)})
	}
	return out
}

func (a *admin) listClosed() []Space {
	out := []Space{}
	for _, s := range a.Hub.ClosedSpaces() {
		out = append(out, Space{Name: s.Name, Description: a.Hub.Description(s.Name), Closed: &s.Since, Container: s.Container, Spare: s.Spare})
	}
	return out
}

// useSpare makes a space from a spare container.
func (a *admin) useSpare(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	if err := a.Hub.CheckNewSpace(r.Space, r.Description); err != nil {
		return nil, nil, err
	}
	p := plan.New("space use")
	p.Add("add the space", r.Space, fmt.Sprintf("in a spare bucket of its own, with %d left after it. No agent can use it until you grant access", len(a.Hub.Spares())-1))
	return p, func(ctx context.Context) (any, error) {
		// An old grant on the name would let someone in.
		if err := a.Registry.ClearSpace(ctx, r.Space); err != nil {
			return nil, err
		}
		container, err := a.Hub.AddSpace(ctx, r.Space, r.Description)
		if err != nil {
			return nil, err
		}
		return recorded(map[string]string{"space": r.Space, "container": container}, a.Hub.RecordEvent(ctx, "space_added", "", identity.OwnerAlias, r.Space+": in "+container, "ok"))
	}, nil
}

func (a *admin) closeSpace(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	p := plan.New("space close")
	closed := slices.ContainsFunc(a.Hub.ClosedSpaces(), func(s server.ClosedSpace) bool { return s.Name == r.Space })
	if !closed {
		if err := a.Hub.CheckCloseSpace(r.Space); err != nil {
			return nil, nil, err
		}
		p.Add("close the space", r.Space, "no agent can read or write there from the next request on. Its files stay, and you can reopen it")
	}
	// A close that stopped part way leaves grants behind.
	if n := a.Registry.Holding(r.Space); n > 0 {
		p.Add("take away all access to it", counted(n, "credential"), "a reopened space starts with no access for anyone")
	}
	if len(p.Steps) == 0 {
		return p, nil, nil
	}
	return p, func(ctx context.Context) (any, error) {
		if !closed {
			if err := a.Hub.CloseSpace(ctx, r.Space); err != nil {
				return nil, err
			}
		}
		if err := a.Registry.ClearSpace(ctx, r.Space); err != nil {
			return nil, fmt.Errorf("the space is closed, and some access to it is still on file. Close it again to clear that: %w", err)
		}
		return recorded(map[string]string{"space": r.Space}, a.Hub.RecordEvent(ctx, "space_closed", "", identity.OwnerAlias, r.Space, "ok"))
	}, nil
}

func (a *admin) reopenSpace(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	if !slices.ContainsFunc(a.Hub.ClosedSpaces(), func(s server.ClosedSpace) bool { return s.Name == r.Space }) {
		return nil, nil, refuse("there is no closed space named %q", r.Space)
	}
	p := plan.New("space reopen")
	p.Add("serve the space again", r.Space, "with the files it had. No agent can use it until you grant access")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Registry.ClearSpace(ctx, r.Space); err != nil {
			return nil, err
		}
		if err := a.Hub.ReopenSpace(ctx, r.Space); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"space": r.Space}, a.Hub.RecordEvent(ctx, "space_reopened", "", identity.OwnerAlias, r.Space, "ok"))
	}, nil
}

func counted(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func (a *admin) describe(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	if _, ok := a.Hub.Space(r.Space); !ok {
		return nil, nil, refuse("there is no space named %q. The spaces are %s", r.Space, strings.Join(a.Hub.SpaceSlugs(), ", "))
	}
	if err := server.CheckDescription(r.Description); err != nil {
		return nil, nil, refusal{err}
	}
	p := plan.New("space describe")
	before := a.Hub.Description(r.Space)
	if before == r.Description {
		return p, nil, nil
	}
	change := fmt.Sprintf("from %q to %q", before, r.Description)
	p.Add("change the description of "+r.Space, change, "every agent that can use the space sees it")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Hub.Describe(ctx, r.Space, r.Description); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"space": r.Space}, a.Hub.RecordEvent(ctx, "space_described", "", identity.OwnerAlias, r.Space+": "+change, "ok"))
	}, nil
}

func (a *admin) revoke(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	cred, err := a.Registry.Find(r.Credential)
	if err != nil {
		return nil, nil, err
	}
	p := plan.New("revoke")
	if cred.Revoked {
		return p, nil, nil
	}
	p.AddPermanent("revoke", cred.Alias+" ("+cred.ID+")", "its next request is refused. Every other credential keeps working")
	return p, func(ctx context.Context) (any, error) {
		if err := a.Registry.Revoke(ctx, cred.ID); err != nil {
			return nil, err
		}
		return recorded(map[string]string{"credential": cred.ID}, a.Hub.RecordEvent(ctx, "credential_revoked", cred.ID, cred.Alias, "", "ok"))
	}, nil
}

func (a *admin) pause(on bool) command {
	name, event, do, note := "resume", "hub_resumed", "accept writes again", ""
	if on {
		name, event, do, note = "pause", "hub_paused", "refuse agents' writes", "reads still work, and the pause outlives a restart"
	}
	return func(context.Context, Request) (*plan.Plan, func(context.Context) (any, error), error) {
		p := plan.New(name)
		if a.Hub.Paused() == on {
			return p, nil, nil
		}
		p.Add(do, "every space", note)
		return p, func(ctx context.Context) (any, error) {
			if err := a.Hub.SetPaused(ctx, on); err != nil {
				return nil, err
			}
			return recorded(map[string]bool{"paused": on}, a.Hub.RecordEvent(ctx, event, "", identity.OwnerAlias, "", "ok"))
		}, nil
	}
}

func (a *admin) file(r Request) (*notebook.Space, string, error) {
	sp, ok := a.Hub.Space(r.Space)
	if !ok {
		return nil, "", refuse("there is no space named %q. The spaces are %s", r.Space, strings.Join(a.Hub.SpaceSlugs(), ", "))
	}
	path, err := notebook.Clean(r.Path)
	if err != nil {
		return nil, "", refuse("%q is not a file path inside a space", r.Path)
	}
	return sp, path, nil
}

func (a *admin) history(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	sp, path, err := a.file(r)
	if err != nil {
		return nil, nil, err
	}
	return view(func(ctx context.Context) (any, error) {
		changes, err := sp.History(ctx, path)
		if err != nil {
			return nil, err
		}
		out := []State{}
		for _, c := range changes {
			out = append(out, State{Fingerprint: c.Fingerprint, Alias: c.Alias, Time: c.Time, Event: c.Event})
		}
		return out, nil
	})
}

func (a *admin) restore(ctx context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	sp, path, err := a.file(r)
	if err != nil {
		return nil, nil, err
	}
	if err := sp.CheckRestore(ctx, path, r.Fingerprint); err != nil {
		if errors.Is(err, notebook.ErrNotFound) {
			return nil, nil, refuse("%s has never held that fingerprint. Run hubctl history to list the ones it has", path)
		}
		return nil, nil, err
	}
	p := plan.New("restore")
	p.Add("write an earlier text back to", r.Space+":"+path, "from the content copy "+r.Fingerprint+". The present text stays in the file's history")
	return p, func(ctx context.Context) (any, error) {
		return sp.Restore(ctx, server.OwnerOp("hubctl restore", r.WriteID), path, r.Fingerprint)
	}, nil
}

func (a *admin) purge(ctx context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	sp, path, err := a.file(r)
	if err != nil {
		return nil, nil, err
	}
	if notebook.KindOf(path) != notebook.Trash {
		return nil, nil, refuse("only a file under trash/ can be purged")
	}
	if _, err := sp.Read(ctx, path); err != nil {
		return nil, nil, err
	}
	p := plan.New("purge")
	p.Add("delete from trash", r.Space+":"+path, "its content copies and audit records stay, so hubctl restore can still bring it back")
	return p, func(ctx context.Context) (any, error) {
		return sp.Purge(ctx, server.OwnerOp("hubctl purge", r.WriteID), path)
	}, nil
}

func (a *admin) alertTest(_ context.Context, r Request) (*plan.Plan, func(context.Context) (any, error), error) {
	var kinds []alert.Kind
	for _, k := range alert.AllKinds {
		if r.Kind == "" || r.Kind == string(k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		return nil, nil, refuse("there is no alert named %q", r.Kind)
	}
	p := plan.New("alert-test")
	for _, k := range kinds {
		p.Add("send a test alert", string(k), "")
	}
	return p, func(ctx context.Context) (any, error) {
		for i, k := range kinds {
			err := a.Alerts.Test(ctx, k)
			if errors.Is(err, alert.ErrNoChannel) {
				return nil, refusal{err}
			}
			if err != nil {
				return nil, fmt.Errorf("%d of %d arrived. %s did not: %w", i, len(kinds), k, err)
			}
		}
		return map[string]int{"sent": len(kinds)}, nil
	}, nil
}
