package ctl

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/admin"
	"github.com/theorange7/foudia-context-hub/internal/plan"
	"github.com/theorange7/foudia-context-hub/internal/ui"
)

// ui serves the owner's page until it has gone unused for a while.
func (r *run) ui() func(context.Context) error {
	hosted := r.fs.String("cloudflare", "", "for a hub hosted on Cloudflare: the repo's deploy/cloudflare directory, which reaches it through your Cloudflare sign-in")
	public := r.fs.String("public-url", "", "the https address of a tunnel to this page. Put a sign-in in front of it, because the link alone would open the page to anyone")
	listen := r.fs.String("listen", "127.0.0.1:0", "loopback address to serve on. Port 0 picks a free one")
	idle := r.fs.Duration("idle", ui.Idle, "how long the page stays up without use, up to 8h")
	noOpen := r.fs.Bool("no-open", false, "print the link and open no browser")
	return func(ctx context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		opts := ui.Options{Instance: c.Instance, Where: "on this computer, " + r.dir, Address: c.Issuer(), Send: r.sendLocal}
		if opts.Address == "" {
			opts.Address = "http://" + c.Listen
		}
		if host, _, err := net.SplitHostPort(*listen); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return usage("--listen must be a loopback address and port, such as 127.0.0.1:8790")
		}
		if *idle < time.Minute || *idle > 8*time.Hour {
			return usage("--idle must be between 1m and 8h")
		}
		opts.Idle = *idle
		at := *listen
		if *public != "" {
			u, err := url.Parse(*public)
			if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
				return usage("--public-url must be an https address with nothing after the host")
			}
			opts.PublicURL = "https://" + u.Host
			at += " and " + opts.PublicURL
		}
		if *hosted != "" {
			h, err := r.hosted(*hosted)
			if err != nil {
				return err
			}
			opts.Where, opts.Send = "hosted at "+c.Issuer(), h.send
		}
		if r.dryRun {
			p := plan.New("ui")
			p.Add("serve a page on "+at, opts.Instance+", "+opts.Where, "it closes after "+idle.String()+" without use")
			return r.showPlan(p)
		}
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		page := ui.New(l.Addr().String(), opts)
		link := page.Link()
		if err := r.out(map[string]string{"link": link}, func(w io.Writer) {
			fmt.Fprintf(w, "%s, %s\nopen this link once: %s\nthe page closes after %s without use, or with Ctrl-C\n", opts.Instance, opts.Where, link, *idle)
		}); err != nil {
			_ = l.Close()
			return err
		}
		if !*noOpen {
			opener := "xdg-open"
			if runtime.GOOS == "darwin" {
				opener = "open"
			}
			if err := exec.CommandContext(ctx, opener, link).Run(); err != nil {
				fmt.Fprintln(r.Stderr, "no browser opened. Open the link yourself")
			}
		}
		return page.Serve(ctx, l)
	}
}

func (r *run) sendLocal(ctx context.Context, command string, req admin.Request) (int, *admin.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return 0, nil, err
	}
	return r.send(ctx, command, body)
}

// callAnswer is what call prints: the hub's answer and its HTTP status.
type callAnswer struct {
	Status   int             `json:"status"`
	Response *admin.Response `json:"response"`
}

// call passes a request on as it is. The request is base64, so that no text
// the owner typed is read by the shell it may travel through.
func (r *run) call() func(context.Context) error {
	command := r.fs.String("command", "", "the admin command")
	request := r.fs.String("request", "", "the request, as JSON in unpadded base64url")
	return func(ctx context.Context) error {
		if err := r.need("command", "request"); err != nil {
			return err
		}
		body, err := base64.RawURLEncoding.DecodeString(*request)
		if err != nil || !json.Valid(body) {
			return usage("--request is not JSON in unpadded base64url")
		}
		if r.dryRun {
			p := plan.New("call")
			p.Add("send the running hub", *command, string(body))
			return r.showPlan(p)
		}
		status, ans, err := r.send(ctx, *command, body)
		if err != nil {
			return err
		}
		return json.NewEncoder(r.Stdout).Encode(callAnswer{status, ans})
	}
}

// containerApp is the container application's name in cloudflare.config.ts.
const containerApp = "context-hub"

// hostedHub reaches a hub on Cloudflare the way an owner does by hand, with
// cf containers ssh and the sign-in cf already holds.
type hostedHub struct {
	dir, account, address string
	http                  *http.Client // nil is the default

	instance string
	woken    time.Time
}

// hosted returns the hub that the config describes and dir deploys.
func (r *run) hosted(dir string) (*hostedHub, error) {
	c, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	if c.PublicURL == "" || c.Storage.AccountID == "" {
		return nil, refused("the config at %s is not a hosted hub's: it needs public_url and account_id", r.dir)
	}
	full, err := filepath.Abs(dir)
	if err != nil || !exists(filepath.Join(full, "cloudflare.config.ts")) {
		return nil, refused("%s holds no cloudflare.config.ts. Name the repo's deploy/cloudflare directory", dir)
	}
	return &hostedHub{dir: full, account: c.Storage.AccountID, address: c.Issuer(), http: r.HTTP}, nil
}

// wakeEvery is how often the hub is asked to stay up. It sleeps after 45
// minutes, and an ssh command does not count as use.
const wakeEvery = time.Minute

// idPattern is what may stand as an ID on a command line.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{7,99}$`)

func (h *hostedHub) send(ctx context.Context, command string, req admin.Request) (int, *admin.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return 0, nil, err
	}
	if err := h.wake(ctx); err != nil {
		return 0, nil, err
	}
	fresh := h.instance == ""
	ans, err := h.call(ctx, command, body)
	if err != nil && !fresh && (req.DryRun || command == "overview" || command == "access") {
		// The hub may have moved to another container. Only a request that
		// changes nothing is sent again.
		h.instance = ""
		ans, err = h.call(ctx, command, body)
	}
	if err != nil {
		h.instance = ""
		return 0, nil, err
	}
	return ans.Status, ans.Response, nil
}

// wake asks for a public page until the hub answers.
func (h *hostedHub) wake(ctx context.Context) error {
	if time.Since(h.woken) < wakeEvery {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := cmp.Or(h.http, &http.Client{Timeout: 30 * time.Second})
	last := "no answer"
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.address+"/.well-known/oauth-protected-resource", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			// Any answer but this one comes from a hub that is up.
			if resp.StatusCode < http.StatusInternalServerError {
				h.woken = time.Now()
				return nil
			}
			last = resp.Status
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the hosted hub did not wake: %s", last)
		case <-time.After(2 * time.Second):
		}
	}
}

func (h *hostedHub) call(ctx context.Context, command string, body []byte) (*callAnswer, error) {
	if h.instance == "" {
		id, err := h.find(ctx)
		if err != nil {
			return nil, err
		}
		h.instance = id
	}
	out, err := h.cf(ctx, "containers", "ssh", h.instance, "--", "/usr/local/bin/hubctl", "call",
		"--command", command, "--request", base64.RawURLEncoding.EncodeToString(body))
	// The answer is one line. Anything around it is the connection's own.
	for line := range bytes.Lines(out) {
		var ans callAnswer
		if json.Unmarshal(line, &ans) == nil && ans.Status != 0 && ans.Response != nil {
			return &ans, nil
		}
	}
	return nil, cmp.Or(err, errors.New("the hosted hub gave no answer. It may run an older version than this hubctl"))
}

// app looks up the container application's ID.
func (h *hostedHub) app(ctx context.Context) (string, error) {
	var apps []struct{ ID, Name string }
	if err := h.list(ctx, &apps, "containers", "applications", "list"); err != nil {
		return "", err
	}
	for _, app := range apps {
		if app.Name == containerApp && idPattern.MatchString(app.ID) {
			return app.ID, nil
		}
	}
	return "", fmt.Errorf("the Cloudflare account has no container application named %s", containerApp)
}

// find looks up the one running container.
func (h *hostedHub) find(ctx context.Context) (string, error) {
	app, err := h.app(ctx)
	if err != nil {
		return "", err
	}
	var running []struct {
		ID     string
		Status struct{ State string }
	}
	if err := h.list(ctx, &running, "containers", "applications", "instances", "list", "--application-id", app, "--state", "active"); err != nil {
		return "", err
	}
	for _, in := range running {
		if in.Status.State == "running" && idPattern.MatchString(in.ID) {
			return in.ID, nil
		}
	}
	return "", errors.New("the hosted hub has no running container")
}

func (h *hostedHub) list(ctx context.Context, into any, args ...string) error {
	out, err := h.cf(ctx, args...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(out, into); err != nil {
		return fmt.Errorf("the answer of cf %s does not parse: %w", strings.Join(args[:3], " "), err)
	}
	return nil
}

// cf runs the Cloudflare CLI that the deploy directory pins.
func (h *hostedHub) cf(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "npx", append([]string{"--no", "--", "cf"}, args...)...)
	cmd.Dir = h.dir
	cmd.Env = append(os.Environ(), "CLOUDFLARE_ACCOUNT_ID="+h.account)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(errOut.String()), "\n")
		return out.Bytes(), fmt.Errorf("cf %s: %w. %s", strings.Join(args[:2], " "), err, clip(lines[len(lines)-1], 300))
	}
	return out.Bytes(), nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}
