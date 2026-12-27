// Command hub is the context hub's MCP server.
//
// At this stage it runs only in development mode: it keeps everything in
// memory, enrols one writer, and prints that writer's token once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/lease"
	"github.com/theorange7/foudia-context-hub/internal/server"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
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

type logAlerts struct{ logger *slog.Logger }

func (l logAlerts) Notify(ctx context.Context, a alert.Alert) {
	l.logger.LogAttrs(ctx, slog.LevelWarn, "alert", slog.String("kind", string(a.Kind)), slog.Any("detail", a.Detail))
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8787", "address to serve plain HTTP on")
	publicURL := flag.String("public-url", "", "the public HTTPS address a tunnel or proxy gives the hub")
	dev := flag.Bool("dev", false, "run in memory with one enrolled writer")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("hub %s (%s)\n", version, commit)
		return nil
	}
	if !*dev {
		return errors.New("only -dev mode exists so far")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	instance := memory.New("instance")
	registry := identity.NewRegistry(instance, nil)
	// One hub writes to an instance. A second hub that finds a live lease
	// exits with an error.
	held, err := lease.Acquire(ctx, instance, time.Minute, nil)
	if err != nil {
		if errors.Is(err, lease.ErrHeld) {
			logAlerts{logger}.Notify(ctx, alert.Alert{Kind: alert.LeaseConflict, Time: time.Now().UTC()})
		}
		return err
	}
	defer func() { _ = held.Release(context.WithoutCancel(ctx)) }()
	go func() {
		if err := held.Heartbeat(ctx, 20*time.Second); err != nil {
			logger.Error("lease lost, stopping", "error", err.Error())
			stop()
		}
	}()

	hub, err := server.New(ctx, server.Options{
		PublicURL: *publicURL,
		Version:   version,
		Identity:  registry,
		Instance:  instance,
		Spaces:    map[string]storage.Store{"dev": memory.New("dev")},
		Alerts:    logAlerts{logger},
		Logger:    logger,
	})
	if err != nil {
		return err
	}
	_, token, err := registry.Enrol(ctx, identity.EnrolRequest{
		Alias:  "dev-writer",
		Tier:   identity.Writer,
		Grants: []identity.Grant{{Space: "dev", Access: identity.Write}},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "development mode: nothing is kept after exit\nspace: dev\nbearer token, shown once: %s\n", token)

	go hub.Run(ctx)

	srv := &http.Server{Addr: *listen, Handler: hub.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	fmt.Fprintf(os.Stderr, "listening on http://%s%s\n", *listen, server.AgentPath)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
