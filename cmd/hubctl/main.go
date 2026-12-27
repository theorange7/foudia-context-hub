// Command hubctl sets up and administers an instance of the context hub.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/theorange7/foudia-context-hub/internal/ctl"
)

// version and commit are set by the release script.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := ctl.Main(ctx, os.Args[1:], ctl.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv,
		Version: version + " (" + commit + ")",
	})
	stop()
	os.Exit(code)
}
