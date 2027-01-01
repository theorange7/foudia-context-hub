// Package ctl is the hubctl command line.
package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// Exit codes.
const (
	ExitOK = 0
	// ExitFailed means something went wrong on the way.
	ExitFailed = 1
	// ExitUsage means the command line was wrong.
	ExitUsage = 2
	// ExitRefused means the request breaks a rule and nothing changed.
	ExitRefused = 3
	// ExitGap means a check ran and found a problem.
	ExitGap = 4
	// ExitNoHub means the hub did not answer on its admin socket.
	ExitNoHub = 5
)

// Env is what the command line needs from its surroundings.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Version        string
	// CloudflareAPI overrides the management API's address, for tests.
	CloudflareAPI string
	// HTTP overrides the client that wakes a hosted hub, for tests.
	HTTP *http.Client
}

// coded is an error with an exit code.
type coded struct {
	code int
	error
}

func usage(format string, args ...any) error { return coded{ExitUsage, fmt.Errorf(format, args...)} }
func refused(format string, args ...any) error {
	return coded{ExitRefused, fmt.Errorf(format, args...)}
}

// run is one invocation.
type run struct {
	Env
	name   string
	fs     *flag.FlagSet
	dir    string
	dryRun bool
	json   bool
}

type cmd struct {
	summary string
	// setup adds the command's flags and returns what runs after parsing.
	setup func(r *run) func(ctx context.Context) error
}

var commands = map[string]cmd{
	"init":           {"write a new instance's config directory", (*run).init},
	"provision":      {"create the containers, their locks and one key for each", (*run).provision},
	"storage-key":    {"load one storage key from standard input", (*run).storageKey},
	"sign-in":        {"let clients sign in through a browser, with GitHub proving it is you", (*run).signIn},
	"alerts":         {"send alerts to a webhook or a Telegram chat", (*run).alerts},
	"cloudflare":     {"write the secrets file that deploys this instance to Cloudflare", (*run).cloudflare},
	"check-store":    {"check the live store against the storage contract", (*run).checkStore},
	"verify-log":     {"walk the audit chains and report the first break", (*run).verifyLog},
	"install":        {"install a hub binary and its launchd or systemd unit", (*run).install},
	"rollback":       {"go back to the previous hub binary", (*run).rollback},
	"status":         {"show the running hub's state", (*run).status},
	"enrol":          {"issue a credential for an agent and show its token once", (*run).enrol},
	"credentials":    {"list the credentials", (*run).credentials},
	"spaces":         {"list the spaces and what each is for", (*run).spaces},
	"space add":      {"create a space: its bucket, locks and key", (*run).spaceAdd},
	"space describe": {"say what a space is for", (*run).spaceDescribe},
	"space spares":   {"make empty buckets that the running hub can turn into spaces", (*run).spaceSpares},
	"space use":      {"make a space from a spare bucket, with no restart", (*run).spaceUse},
	"space close":    {"stop serving a space and keep its files", (*run).spaceClose},
	"space reopen":   {"serve a closed space again", (*run).spaceReopen},
	"rename":         {"change an agent's name", (*run).rename},
	"device":         {"change the device label of one credential", (*run).device},
	"apps":           {"list the apps that are signed in", (*run).apps},
	"disconnect":     {"end one app's sign-in", (*run).disconnect},
	"access":         {"say what a credential may do at a path", (*run).access},
	"ui":             {"open a page on this computer to manage agents and spaces", (*run).ui},
	"call":           {"send one admin request, for hubctl ui to reach a hosted hub", (*run).call},
	"grant":          {"set or remove one grant", (*run).grant},
	"revoke":         {"revoke one credential", (*run).revoke},
	"logs":           {"show the hub's log, all of it or what matters for one alert", (*run).logs},
	"connections":    {"show what has connected, from where and when", (*run).connections},
	"pause":          {"refuse agents' writes", (*run).pause},
	"resume":         {"accept writes again", (*run).resume},
	"history":        {"list the states a file has held", (*run).history},
	"restore":        {"return a file to an earlier state", (*run).restore},
	"purge":          {"delete a file from trash", (*run).purge},
	"alert-test":     {"send each alert once, as a test", (*run).alertTest},
}

// Commands lists the command names in order.
func Commands() []string {
	out := make([]string, 0, len(commands))
	for name := range commands {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func help(w io.Writer) {
	fmt.Fprint(w, "usage: hubctl <command> [flags]\n\ncommands:\n")
	for _, name := range Commands() {
		fmt.Fprintf(w, "  %-14s %s\n", name, commands[name].summary)
	}
	fmt.Fprint(w, `
every command takes:
  --config <dir>  the instance's config directory (default $HUB_CONFIG, or ~/.config/context-hub)
  --dry-run       print the plan and change nothing
  --json          print JSON

run hubctl <command> --help for a command's own flags.

exit codes: 0 done, 1 failed, 2 wrong command line, 3 refused with nothing changed,
4 a check found a problem, 5 the hub did not answer
`)
}

// Main runs one command and returns its exit code.
func Main(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 {
		help(env.Stderr)
		return ExitUsage
	}
	switch args[0] {
	case "help", "-h", "--help":
		help(env.Stdout)
		return ExitOK
	case "version", "-version", "--version":
		fmt.Fprintln(env.Stdout, "hubctl", env.Version)
		return ExitOK
	}
	if len(args) > 1 && args[0] == "space" {
		// The one group of commands: its name and the next word are one.
		args = append([]string{args[0] + " " + args[1]}, args[2:]...)
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(env.Stderr, "hubctl: there is no command %q. Run hubctl help\n", args[0])
		return ExitUsage
	}
	r := &run{Env: env, name: args[0], fs: flag.NewFlagSet("hubctl "+args[0], flag.ContinueOnError)}
	r.fs.SetOutput(env.Stderr)
	def := env.Getenv("HUB_CONFIG")
	if def == "" {
		if home := env.Getenv("HOME"); home != "" {
			def = filepath.Join(home, ".config", "context-hub")
		}
	}
	if def == "" && exists(config.ContainerSocket) {
		// A host's shell into the container may set no HOME.
		def = filepath.Dir(config.ContainerSocket)
	}
	r.fs.StringVar(&r.dir, "config", def, "the instance's config directory")
	r.fs.BoolVar(&r.dryRun, "dry-run", false, "print the plan and change nothing")
	r.fs.BoolVar(&r.json, "json", false, "print JSON")
	fn := c.setup(r)
	if err := r.fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	err := func() error {
		if r.fs.NArg() > 0 {
			return usage("unexpected argument %q. Every input is a flag", r.fs.Arg(0))
		}
		abs, err := filepath.Abs(r.dir)
		if err != nil || r.dir == "" {
			return usage("name the config directory with --config")
		}
		r.dir = abs
		return fn(ctx)
	}()
	if err == nil {
		return ExitOK
	}
	code := ExitFailed
	var c2 coded
	if errors.As(err, &c2) {
		code = c2.code
	}
	if r.json {
		_ = json.NewEncoder(env.Stdout).Encode(map[string]any{"error": err.Error(), "exit": code})
	} else {
		fmt.Fprintf(env.Stderr, "hubctl %s: %v\n", r.name, err)
	}
	return code
}

// need reports the first required flag that is empty.
func (r *run) need(names ...string) error {
	for _, n := range names {
		if f := r.fs.Lookup(n); f.Value.String() == "" {
			return usage("--%s is required", n)
		}
	}
	return nil
}

// out prints a result as JSON, or as text through text.
func (r *run) out(v any, text func(w io.Writer)) error {
	if r.json {
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	text(r.Stdout)
	return nil
}

// showPlan prints the plan of a dry run.
func (r *run) showPlan(p *plan.Plan) error {
	return r.out(map[string]any{"dry_run": true, "plan": p}, func(w io.Writer) {
		p.Print(w)
		fmt.Fprintln(w, "dry run: nothing was changed")
	})
}

// progress prints a line as a step finishes. JSON output stays clean.
func (r *run) progress(format string, args ...any) {
	w := r.Stdout
	if r.json {
		w = r.Stderr
	}
	fmt.Fprintf(w, format+"\n", args...)
}

// list is a flag that can be given more than once.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
