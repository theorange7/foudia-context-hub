package ctl

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

// readSecret runs read, which takes a secret from standard input. At a
// terminal it first prints a prompt and turns the echo off, so the secret
// stays off the screen and out of the scrollback.
func (r *run) readSecret(ctx context.Context, prompt string, read func() error) error {
	f, ok := r.Stdin.(*os.File)
	if !ok {
		return read()
	}
	if info, err := f.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return read()
	}
	echo := func(arg string) error {
		// The restore has to run after an interrupt, so it takes no context.
		cmd := exec.Command("stty", arg)
		cmd.Stdin = f
		return cmd.Run()
	}
	if err := echo("-echo"); err != nil {
		return refused("standard input would show the secret on the screen. Pipe the secret in")
	}
	defer func() {
		_ = echo("echo")
		fmt.Fprintln(r.Stderr)
	}()
	fmt.Fprint(r.Stderr, prompt)
	done := make(chan error, 1)
	go func() { done <- read() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
