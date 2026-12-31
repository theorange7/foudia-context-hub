// Command hub is the context hub's MCP server.
//
// With -config it serves the instance that hubctl set up in a config
// directory. With -dev it keeps everything in memory, enrols one writer, and
// prints that writer's token once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/admin"
	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/lease"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
	"github.com/theorange7/foudia-context-hub/internal/stores"
)

// version and commit are set by the release script.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hub:", err)
		os.Exit(1)
	}
}

func run() error {
	configDir := flag.String("config", "", "the instance's config directory, written by hubctl init")
	dev := flag.Bool("dev", false, "run in memory with one enrolled writer")
	container := flag.Bool("container", false, "read the config from "+config.HubEnv+" and "+config.SecretsEnv+", and serve a hosting platform's proxy")
	listen := flag.String("listen", "127.0.0.1:8787", "with -dev: address to serve plain HTTP on")
	publicURL := flag.String("public-url", "", "with -dev: the public HTTPS address a tunnel or proxy gives the hub")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("hub %s (%s)\n", version, commit)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case *dev && *configDir != "", *container && (*dev || *configDir != ""):
		return errors.New("use one of -config, -container and -dev")
	case *dev:
		c := config.Defaults("dev")
		c.Listen, c.PublicURL = *listen, *publicURL
		return serve(ctx, stop, c, &stores.Set{
			Instance: memory.New("instance"),
			Spaces:   map[string]storage.Store{"dev": memory.New("dev")},
		}, &config.Secrets{}, mode{dev: true})
	case *container:
		c, secrets, err := config.FromContainer(os.Getenv)
		if err != nil {
			return err
		}
		set, err := stores.Open(ctx, c, secrets)
		if err != nil {
			return err
		}
		return serve(ctx, stop, c, set, secrets, mode{container: true})
	case *configDir != "":
		c, secrets, err := config.Load(*configDir)
		if err != nil {
			return err
		}
		set, err := stores.Open(ctx, c, secrets)
		if err != nil {
			return err
		}
		return serve(ctx, stop, c, set, secrets, mode{dir: *configDir})
	}
	return errors.New("name the instance's config directory with -config, or use -dev")
}

// mode is how the hub was started.
type mode struct {
	dir       string // the config directory
	container bool
	dev       bool
}

// serve runs the hub until ctx ends.
func serve(ctx context.Context, stop context.CancelFunc, c *config.Config, set *stores.Set, secrets *config.Secrets, m mode) (err error) {
	if c.Auth.SignIn() && secrets.GitHubClientSecret == "" {
		return errors.New("sign-in is on and secrets.json holds no GitHub client secret. Run hubctl sign-in")
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	sender, err := c.AlertSender(secrets)
	switch {
	case err != nil && m.container && c.Alerts.WebhookKeyOnHost:
		// hubctl cannot check a key that is kept at the host. A bad one costs
		// the alerts, not the hub.
		logger.Error("alerts go to the log only", "error", err.Error())
		sender = nil
	case err != nil:
		return err
	}
	state := ""
	if m.dir != "" {
		state = filepath.Join(m.dir, config.AlertState)
	}
	alerts := alert.NewQueue(alert.QueueOptions{Instance: c.Instance, Sender: sender, Logger: logger, StatePath: state, InfoAfter: c.Alerts.InfoAfter})
	// The queue outlives ctx, so that an alert about a failed start or about
	// the last requests still goes out.
	alertCtx, stopAlerts := context.WithCancel(context.WithoutCancel(ctx))
	defer stopAlerts()
	go alerts.Run(alertCtx)
	starting := true
	defer func() {
		if err != nil && starting && ctx.Err() == nil {
			alerts.Notify(alertCtx, startFailure(err))
		}
		last, cancel := context.WithTimeout(alertCtx, 15*time.Second)
		defer cancel()
		alerts.Flush(last)
	}()

	// One hub writes to an instance. A second hub that finds a live lease
	// exits with an error, before it reads any state.
	ttl, wait := time.Duration(c.Lease.TTL), time.Duration(0)
	if m.container {
		wait = ttl + 10*time.Second
	}
	held, err := lease.AcquireWithin(ctx, set.Instance, ttl, wait, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = held.Release(context.WithoutCancel(ctx)) }()
	var lost atomic.Bool
	go func() {
		if err := held.Heartbeat(ctx, time.Duration(c.Lease.Heartbeat)); err != nil {
			lost.Store(true)
			logger.Error("lease lost, stopping", "error", err.Error())
			alerts.Notify(alertCtx, alert.Alert{Kind: alert.LeaseConflict, Time: time.Now().UTC(), Detail: map[string]string{
				"detail": "this hub lost its lease while it ran, and it stopped"}})
			stop()
		}
	}()

	registry := identity.NewRegistry(set.Instance, nil)
	registry.CuratorTTL = time.Duration(c.Auth.CuratorTTL)
	if err := registry.Load(ctx); err != nil {
		return err
	}
	containers := map[string]string{}
	if c.Storage.Adapter == "r2" { // the page's deletion steps are Cloudflare's
		for _, sp := range c.Spaces {
			containers[sp.Slug] = sp.Container
		}
	}
	hub, err := server.New(ctx, server.Options{
		PublicURL:  c.PublicURL,
		Version:    version,
		Identity:   registry,
		Instance:   set.Instance,
		Spaces:     set.Spaces,
		Locked:     set.Locked,
		Spares:     set.Spares,
		Containers: containers,
		FlagWords:  c.FlagWords,
		Alerts:     alerts,
		Limits: server.Limits{
			PerCredential: c.Limits.PerCredential, PerAddress: c.Limits.PerAddressSignin,
			RateSpike: c.Limits.RateSpike, DenialBurst: c.Limits.DenialBurst,
		},
		Logger:              logger,
		IdleTimeout:         time.Duration(c.Sessions.IdleTimeout),
		ClientAddressHeader: c.ClientAddressHeader,
		BehindProxy:         m.container,
		SignIn:              signIn(c, secrets, registry),
	})
	if err != nil {
		return err
	}

	starting = false

	if m.dev {
		_, token, err := registry.Enrol(ctx, identity.EnrolRequest{
			Alias:  "dev-writer",
			Grants: []identity.Grant{{Space: "dev", Access: identity.Write}},
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "development mode: nothing is kept after exit\nspace: dev\nbearer token, shown once: %s\n", token)
	} else {
		path, err := c.SocketPath(m.dir)
		if err != nil {
			return err
		}
		l, err := listenAdmin(path)
		if err != nil {
			return err
		}
		adminSrv := &http.Server{
			Handler:           admin.Handler(admin.Options{Instance: c.Instance, Version: version, Hub: hub, Registry: registry, Alerts: alerts}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() { _ = adminSrv.Serve(l) }()
		defer func() { _ = adminSrv.Close() }()
	}

	go hub.Run(ctx)
	go flushConnections(ctx, registry, hub)
	defer func() {
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = registry.Flush(last)
		if !lost.Load() {
			// Another hub may own the audit chain by now.
			hub.Close(last)
		}
	}()

	public, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: hub.Handler(), ReadHeaderTimeout: 10 * time.Second}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("started", "instance", c.Instance, "version", version, "listen", c.Listen, "paused", hub.Paused(), "sign_in", c.Auth.SignIn(), "alerts_delivered", sender != nil)
	fmt.Fprintf(os.Stderr, "listening on http://%s%s\n", public.Addr(), server.AgentPath)
	if err := srv.Serve(public); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// Requests in flight finish before the lease is given up.
	<-drained
	return nil
}

// signIn turns the config's auth section into the server's terms.
func signIn(c *config.Config, secrets *config.Secrets, registry *identity.Registry) *server.SignIn {
	if !c.Auth.SignIn() {
		return nil
	}
	in := &server.SignIn{
		Owner:             &oauth.GitHub{ClientID: c.Auth.GitHubClientID, ClientSecret: secrets.GitHubClientSecret, UserID: c.Auth.GitHubUserID},
		Credentials:       registry,
		AllowRegistration: c.Auth.AllowRegistration,
		AccessTTL:         time.Duration(c.Auth.AccessTTL),
		RefreshTTL:        time.Duration(c.Auth.RefreshTTL),
		CuratorTTL:        time.Duration(c.Auth.CuratorTTL),
	}
	for _, cl := range c.Auth.Clients {
		in.Clients = append(in.Clients, oauth.Client{ID: cl.ID, Name: cl.Name, RedirectURIs: cl.RedirectURIs})
	}
	return in
}

// startFailure is the alert for a hub that could not start.
func startFailure(err error) alert.Alert {
	a := alert.Alert{Kind: alert.StorageFailure, Time: time.Now().UTC(), Detail: map[string]string{
		"reason": alert.ReasonNotStarted, "detail": "the hub could not start. Its log says why"}}
	switch {
	case errors.Is(err, lease.ErrHeld):
		a.Kind, a.Detail["detail"] = alert.LeaseConflict, "this hub did not start, because another holds the lease"
	case errors.Is(err, audit.ErrBroken):
		a.Kind = alert.ChainBreak
	}
	return a
}

func flushConnections(ctx context.Context, r *identity.Registry, hub *server.Hub) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.Flush(ctx); err != nil {
				hub.StorageFailed(ctx, "instance", fmt.Errorf("connections not saved: %w", err))
			}
		}
	}
}

// listenAdmin opens the admin socket for its owner only. It replaces a
// socket that a stopped hub left behind, and nothing else.
func listenAdmin(path string) (net.Listener, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case info.Mode()&fs.ModeSocket == 0:
		return nil, fmt.Errorf("the admin socket path %s holds something that is not a socket", path)
	default:
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("another process answers on the admin socket %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}
