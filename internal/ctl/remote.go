package ctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/admin"
	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// ask sends one admin command to the running hub.
func (r *run) ask(ctx context.Context, command string, req admin.Request, result any) (*plan.Plan, error) {
	path := config.ContainerSocket
	// In a container there is no config directory, and the socket has one
	// fixed place.
	if exists(filepath.Join(r.dir, config.HubFile)) || !exists(path) {
		c, err := r.loadConfig()
		if err != nil {
			return nil, err
		}
		if path, err = c.SocketPath(r.dir); err != nil {
			return nil, coded{ExitRefused, err}
		}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
			},
		},
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hub/v1/"+command, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(hreq)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return nil, coded{ExitNoHub, fmt.Errorf("the hub does not answer at %s. Is it running?", path)}
		}
		return nil, err
	}
	defer resp.Body.Close()
	var ans admin.Response
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		return nil, fmt.Errorf("the hub's answer (HTTP %d) does not parse: %w", resp.StatusCode, err)
	}
	switch {
	case resp.StatusCode == http.StatusUnprocessableEntity:
		return nil, coded{ExitRefused, errors.New(ans.Error)}
	case resp.StatusCode != http.StatusOK:
		return nil, errors.New(ans.Error)
	}
	if result != nil && ans.Result != nil {
		if err := json.Unmarshal(ans.Result, result); err != nil {
			return nil, err
		}
	}
	return ans.Plan, nil
}

// view runs a read-only command. Its dry run asks the hub nothing.
func (r *run) view(ctx context.Context, command string, req admin.Request, result any, text func(io.Writer)) error {
	if r.dryRun {
		p := plan.New(command)
		p.Add("ask the running hub", command, "changes nothing")
		return r.showPlan(p)
	}
	if _, err := r.ask(ctx, command, req, result); err != nil {
		return err
	}
	return r.out(result, text)
}

// change runs a command that changes something.
func (r *run) change(ctx context.Context, command string, req admin.Request, done string) error {
	req.DryRun = r.dryRun
	var result json.RawMessage
	p, err := r.ask(ctx, command, req, &result)
	if err != nil {
		return err
	}
	if r.dryRun {
		return r.showPlan(p)
	}
	return r.out(map[string]any{"plan": p, "result": result}, func(w io.Writer) {
		if len(p.Steps) == 0 {
			fmt.Fprintln(w, "nothing to change")
			return
		}
		fmt.Fprintln(w, done)
	})
}

func table(w io.Writer, rows ...[]string) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	_ = tw.Flush()
}

func when(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (r *run) status() func(context.Context) error {
	return func(ctx context.Context) error {
		var s admin.Status
		return r.view(ctx, "status", admin.Request{}, &s, func(w io.Writer) {
			table(w, []string{"instance", s.Instance}, []string{"version", s.Version}, []string{"paused", fmt.Sprint(s.Paused)},
				[]string{"spaces", strings.Join(s.Spaces, ", ")}, []string{"live credentials", fmt.Sprint(s.Credentials)})
		})
	}
}

// parseGrant reads <access>:<space>[:<path>].
func parseGrant(s string) (admin.Grant, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) < 2 {
		return admin.Grant{}, usage("%q is not a grant. Write it as read:home or write:home:projects/garden/", s)
	}
	g := admin.Grant{Access: parts[0], Space: parts[1]}
	if len(parts) == 3 {
		g.Path = parts[2]
	}
	return g, nil
}

func (r *run) enrol() func(context.Context) error {
	var grants list
	alias := r.fs.String("alias", "", "the name other agents see")
	tier := r.fs.String("tier", "", "reader, writer or curator")
	r.fs.Var(&grants, "grant", "a grant, as read:home or write:home:projects/garden/. Repeat it for more")
	device := r.fs.String("device", "", "where the agent runs. Shown only in hubctl")
	vendor := r.fs.String("vendor", "", "the agent's vendor. Shown only in hubctl")
	model := r.fs.String("model", "", "the agent's model. Shown only in hubctl")
	client := r.fs.String("client", "", "the agent's client. Shown only in hubctl")
	signIn := r.fs.Bool("sign-in", false, "issue no bearer token. A client binds to the credential when you sign in and pick it")
	return func(ctx context.Context) error {
		if err := r.need("alias", "tier"); err != nil {
			return err
		}
		req := admin.Request{DryRun: r.dryRun, Alias: *alias, Tier: *tier, Device: *device, Vendor: *vendor, Model: *model, Client: *client, SignIn: *signIn}
		for _, s := range grants {
			g, err := parseGrant(s)
			if err != nil {
				return err
			}
			req.Grants = append(req.Grants, g)
		}
		var e admin.Enrolled
		p, err := r.ask(ctx, "enrol", req, &e)
		if err != nil {
			return err
		}
		if r.dryRun {
			return r.showPlan(p)
		}
		return r.out(e, func(w io.Writer) {
			fmt.Fprintf(w, "enrolled %s as a %s, credential %s\nendpoint path: %s\n", e.Credential.Alias, e.Credential.Tier, e.Credential.ID, e.Endpoint)
			if e.Credential.Expires != nil {
				fmt.Fprintf(w, "expires: %s\n", when(*e.Credential.Expires))
			}
			if e.Token == "" {
				fmt.Fprintln(w, "no bearer token: connect a client to the endpoint, sign in, and pick this credential")
				return
			}
			fmt.Fprintf(w, "bearer token, shown once:\n%s\n", e.Token)
		})
	}
}

func grantText(g admin.Grant) string {
	s := g.Access + ":" + g.Space
	if g.Path != "" {
		s += ":" + g.Path
	}
	return s
}

func (r *run) credentials() func(context.Context) error {
	return func(ctx context.Context) error {
		list := []admin.Credential{}
		return r.view(ctx, "credentials", admin.Request{}, &list, func(w io.Writer) {
			rows := [][]string{{"ID", "ALIAS", "TIER", "STATE", "REACHED BY", "DEVICE", "GRANTS"}}
			for _, c := range list {
				var gs []string
				for _, g := range c.Grants {
					gs = append(gs, grantText(g))
				}
				by := "token"
				if c.SignIn {
					by = "sign-in"
				}
				rows = append(rows, []string{c.ID, c.Alias, c.Tier, c.State, by, dash(c.Device), dash(strings.Join(gs, " "))})
			}
			table(w, rows...)
		})
	}
}

func (r *run) connections() func(context.Context) error {
	return func(ctx context.Context) error {
		list := []identity.Connection{}
		return r.view(ctx, "connections", admin.Request{}, &list, func(w io.Writer) {
			rows := [][]string{{"ALIAS", "CREDENTIAL", "ADDRESS", "CLIENT", "FIRST SEEN", "LAST SEEN"}}
			for _, c := range list {
				rows = append(rows, []string{c.Alias, c.CredentialID, c.Address, dash(c.ClientName), when(c.FirstSeen), when(c.LastSeen)})
			}
			table(w, rows...)
		})
	}
}

func (r *run) grant() func(context.Context) error {
	cred := r.fs.String("credential", "", "the credential's ID, or its alias when only one holds it")
	set := r.fs.String("set", "", "the grant to set, as none:home:projects/tax/, read:home or write:home:projects/garden/")
	remove := r.fs.String("remove", "", "the grant to remove, as home or home:projects/garden/")
	return func(ctx context.Context) error {
		if err := r.need("credential"); err != nil {
			return err
		}
		if (*set == "") == (*remove == "") {
			return usage("give either --set or --remove")
		}
		text := *set
		if *remove != "" {
			text = "none:" + *remove
		}
		g, err := parseGrant(text)
		if err != nil {
			return err
		}
		return r.change(ctx, "grant", admin.Request{Credential: *cred, Grants: []admin.Grant{g}, Remove: *remove != ""}, "done. It applies to the credential's next request")
	}
}

func (r *run) revoke() func(context.Context) error {
	cred := r.fs.String("credential", "", "the credential's ID, or its alias when only one holds it")
	return func(ctx context.Context) error {
		if err := r.need("credential"); err != nil {
			return err
		}
		return r.change(ctx, "revoke", admin.Request{Credential: *cred}, "revoked. Its next request is refused")
	}
}

func (r *run) pause() func(context.Context) error {
	return func(ctx context.Context) error {
		return r.change(ctx, "pause", admin.Request{}, "paused. Agents can read and cannot write")
	}
}

func (r *run) resume() func(context.Context) error {
	return func(ctx context.Context) error {
		return r.change(ctx, "resume", admin.Request{}, "resumed")
	}
}

func (r *run) fileFlags() (space, path *string) {
	return r.fs.String("space", "", "the space"), r.fs.String("path", "", "the file's path inside the space")
}

func (r *run) history() func(context.Context) error {
	space, path := r.fileFlags()
	return func(ctx context.Context) error {
		if err := r.need("space", "path"); err != nil {
			return err
		}
		states := []admin.State{}
		return r.view(ctx, "history", admin.Request{Space: *space, Path: *path}, &states, func(w io.Writer) {
			rows := [][]string{{"TIME", "ALIAS", "EVENT", "FINGERPRINT"}}
			for _, s := range states {
				rows = append(rows, []string{when(s.Time), s.Alias, s.Event, dash(s.Fingerprint)})
			}
			table(w, rows...)
		})
	}
}

func writeID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "hubctl-" + hex.EncodeToString(b), nil
}

func (r *run) restore() func(context.Context) error {
	space, path := r.fileFlags()
	fp := r.fs.String("fingerprint", "", "the state to go back to, from hubctl history")
	return func(ctx context.Context) error {
		if err := r.need("space", "path", "fingerprint"); err != nil {
			return err
		}
		id, err := writeID()
		if err != nil {
			return err
		}
		return r.change(ctx, "restore", admin.Request{Space: *space, Path: *path, Fingerprint: *fp, WriteID: id}, "restored")
	}
}

func (r *run) purge() func(context.Context) error {
	space, path := r.fileFlags()
	return func(ctx context.Context) error {
		if err := r.need("space", "path"); err != nil {
			return err
		}
		id, err := writeID()
		if err != nil {
			return err
		}
		return r.change(ctx, "purge", admin.Request{Space: *space, Path: *path, WriteID: id}, "purged")
	}
}

func (r *run) alertTest() func(context.Context) error {
	kind := r.fs.String("kind", "", "send one alert. Empty sends every one")
	return func(ctx context.Context) error {
		return r.change(ctx, "alert-test", admin.Request{Kind: *kind}, "sent, and Telegram took every one. Check that they arrived")
	}
}
