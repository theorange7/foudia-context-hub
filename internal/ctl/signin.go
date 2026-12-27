package ctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// signIn changes the auth section of hub.json. The hub reads it at start.
func (r *run) signIn() func(context.Context) error {
	var clients list
	app := r.fs.String("github-client-id", "", "the GitHub OAuth app's client ID. The app's secret is read from standard input")
	user := r.fs.Int64("github-user-id", 0, "your GitHub account's number, from https://api.github.com/users/<login>")
	publicURL := r.fs.String("public-url", "", "the https address a tunnel or proxy gives the hub")
	r.fs.Var(&clients, "client", "a client to register by hand, as <id>=<redirect address>. Repeat it for more")
	registration := r.fs.String("registration", "", "on or off: whether a client may register itself. It starts off")
	off := r.fs.Bool("off", false, "turn sign-in off and forget the GitHub app")
	return func(ctx context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		if *off && (*app != "" || *user != 0 || len(clients) > 0 || *registration != "") {
			return usage("--off goes with no other setting")
		}
		p := plan.New("sign-in")
		file := filepath.Join(r.dir, config.HubFile)
		if *publicURL != "" {
			c.PublicURL = *publicURL
			p.Add("set the public address", *publicURL, "")
		}
		if *user != 0 {
			c.Auth.GitHubUserID = *user
			p.Add("accept one GitHub account", fmt.Sprint(*user), "and refuse every other")
		}
		if *app != "" {
			c.Auth.GitHubClientID = *app
			p.Add("prove it is you through the GitHub app", *app, "its callback address must be "+c.Issuer()+oauth.CallbackPath)
			p.Add("read the app's client secret from standard input", filepath.Join(r.dir, config.SecretsFile), "")
		}
		for _, text := range clients {
			id, redirect, ok := strings.Cut(text, "=")
			if !ok {
				return usage("%q is not a client. Write it as my-client=https://app.example.com/callback", text)
			}
			i := slices.IndexFunc(c.Auth.Clients, func(have config.SignInClient) bool { return have.ID == id })
			if i < 0 {
				c.Auth.Clients = append(c.Auth.Clients, config.SignInClient{ID: id, Name: id})
				i = len(c.Auth.Clients) - 1
			}
			if !slices.Contains(c.Auth.Clients[i].RedirectURIs, redirect) {
				c.Auth.Clients[i].RedirectURIs = append(c.Auth.Clients[i].RedirectURIs, redirect)
			}
			p.Add("register the client", id, "it may return to "+redirect)
		}
		switch *registration {
		case "":
		case "on", "off":
			c.Auth.AllowRegistration = *registration == "on"
			p.Add("turn self-registration "+*registration, "clients", "")
		default:
			return usage("--registration takes on or off")
		}
		if *off {
			c.Auth.GitHubClientID, c.Auth.GitHubUserID, c.Auth.Clients, c.Auth.AllowRegistration = "", 0, nil, false
			p.Add("turn sign-in off", file, "bearer tokens keep working")
			p.Add("forget the GitHub app's client secret", filepath.Join(r.dir, config.SecretsFile), "")
		}
		if len(p.Steps) == 0 {
			return usage("name something to set. Run hubctl sign-in --help")
		}
		if err := c.Validate(); err != nil {
			return coded{ExitRefused, err}
		}
		if !*off && !c.Auth.SignIn() {
			return refused("sign-in is off. Give --github-client-id and --github-user-id to turn it on")
		}
		p.Add("write the config", file, "the hub reads it when it next starts")
		if r.dryRun {
			return r.showPlan(p)
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		switch {
		case *off:
			s.GitHubClientSecret = ""
		case *app != "":
			var line string
			err := r.readSecret(ctx, "GitHub client secret (hidden): ", func() (err error) {
				line, err = bufio.NewReader(io.LimitReader(r.Stdin, 4096)).ReadString('\n')
				return err
			})
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if s.GitHubClientSecret = strings.TrimSpace(line); s.GitHubClientSecret == "" {
				return refused("standard input holds no client secret, and nothing was changed")
			}
		}
		if err := config.SaveSecrets(r.dir, s); err != nil {
			return err
		}
		if err := config.SaveConfig(r.dir, c); err != nil {
			return err
		}
		callback := ""
		if c.Auth.SignIn() {
			callback = c.Issuer() + oauth.CallbackPath
		}
		return r.out(map[string]any{"sign_in": c.Auth.SignIn(), "callback": callback}, func(w io.Writer) {
			if callback == "" {
				fmt.Fprintln(w, "sign-in is off from the hub's next start")
				return
			}
			if c.ClientAddressHeader == "" {
				fmt.Fprintln(w, "note: client_address_header is empty, so behind a tunnel every caller shares one address and one rate limit")
			}
			fmt.Fprintf(w, "sign-in is on from the hub's next start\nthe GitHub app's callback address: %s\nnext: hubctl enrol --sign-in\n", callback)
		})
	}
}
