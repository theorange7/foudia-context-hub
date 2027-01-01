package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/install"
	"github.com/theorange7/foudia-context-hub/internal/plan"
	"github.com/theorange7/foudia-context-hub/internal/provision"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/conformance"
	"github.com/theorange7/foudia-context-hub/internal/stores"
)

func (r *run) loadConfig() (*config.Config, error) {
	c, err := config.LoadConfig(r.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refused("there is no instance at %s. Run hubctl init first", r.dir)
	}
	if err != nil {
		return nil, coded{ExitRefused, err}
	}
	return c, nil
}

func (r *run) init() func(context.Context) error {
	var spaces, flagWords list
	fs := r.fs
	instance := fs.String("instance", "", "the instance's name, such as personal")
	listen := fs.String("listen", "127.0.0.1:8787", "loopback address the hub serves on")
	publicURL := fs.String("public-url", "", "the https address a tunnel or proxy gives the hub")
	header := fs.String("client-address-header", "", "header in which the tunnel puts the caller's address, such as Cf-Connecting-Ip")
	adapter := fs.String("adapter", "", "r2, s3, gcs or azure")
	account := fs.String("account-id", "", "the Cloudflare account ID, for r2")
	jurisdiction := fs.String("jurisdiction", "", "the R2 jurisdiction, such as eu")
	endpoint := fs.String("endpoint", "", "the store's address, where the adapter needs one")
	region := fs.String("region", "", "the store's region, for s3")
	pathStyle := fs.Bool("path-style", false, "put the bucket in the path, for S3-compatible stores that need it")
	checksum := fs.Bool("checksum-when-required", false, "send a checksum only when the store requires one")
	prefix := fs.String("container-prefix", "context-hub", "start of each container's name")
	socket := fs.String("admin-socket", "admin.sock", "the admin socket, inside the config directory unless absolute")
	fs.Var(&spaces, "space", "a space to create, as <slug> or <slug>=<container>. Repeat it for more")
	fs.Var(&flagWords, "flag-word", "a vendor or model name that raises an alert when a write contains it. Repeat it for more")
	return func(context.Context) error {
		if err := r.need("instance", "adapter", "space"); err != nil {
			return err
		}
		if exists(filepath.Join(r.dir, config.HubFile)) {
			return refused("an instance exists at %s already", r.dir)
		}
		c := config.Defaults(*instance)
		c.Listen, c.PublicURL, c.ClientAddressHeader, c.AdminSocket = *listen, *publicURL, *header, *socket
		c.FlagWords = append(c.FlagWords, flagWords...)
		base := *prefix + "-" + *instance + "-"
		c.Storage = config.Storage{
			Adapter: *adapter, AccountID: *account, Jurisdiction: *jurisdiction, Endpoint: *endpoint, Region: *region,
			PathStyle: *pathStyle, InstanceContainer: base + "instance", CredentialRef: "instance",
		}
		if *checksum {
			c.Storage.ChecksumMode = "when_required"
		}
		for _, s := range spaces {
			slug, container, named := strings.Cut(s, "=")
			if !named {
				container = base + "space-" + slug
			}
			sp := config.Space{Slug: slug, Container: container, CredentialRef: "space-" + slug}
			if *adapter != "r2" {
				// Only R2 can lock a prefix. Elsewhere the audit chain and
				// the content copies get a container of their own.
				sp.LockedContainer = container + "-locked"
			}
			c.Spaces = append(c.Spaces, sp)
		}
		if err := c.Validate(); err != nil {
			return coded{ExitRefused, err}
		}
		if _, err := c.SocketPath(r.dir); err != nil {
			return coded{ExitRefused, err}
		}
		p := plan.New("init")
		p.Add("create the config directory", r.dir, "for its owner only")
		p.Add("write the config", filepath.Join(r.dir, config.HubFile), "")
		p.Add("write an empty secrets file", filepath.Join(r.dir, config.SecretsFile), "for its owner only")
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := config.SaveSecrets(r.dir, &config.Secrets{Storage: map[string]config.StorageKey{}}); err != nil {
			return err
		}
		if err := config.SaveConfig(r.dir, c); err != nil {
			return err
		}
		return r.out(map[string]any{"config": r.dir}, func(w io.Writer) {
			fmt.Fprintf(w, "instance %s started at %s\nnext: hubctl provision --dry-run\n", c.Instance, r.dir)
		})
	}
}

func (r *run) provision() func(context.Context) error {
	adopt := r.fs.Bool("adopt", false, "use a bucket that exists already")
	terraform := r.fs.Bool("terraform", false, "print the plan as Terraform and change nothing")
	fromStdin := r.fs.Bool("admin-token-stdin", false, "read the admin token from standard input, not from $CLOUDFLARE_API_TOKEN")
	return func(ctx context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		if *terraform {
			text, err := provision.Terraform(c)
			if err != nil {
				return coded{ExitRefused, err}
			}
			_, err = io.WriteString(r.Stdout, text)
			return err
		}
		p, err := provision.Plan(c, "provision")
		if err != nil {
			return coded{ExitRefused, err}
		}
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := r.applyR2(ctx, c, *fromStdin, *adopt); err != nil {
			return err
		}
		return r.out(map[string]any{"plan": p, "done": true}, func(w io.Writer) {
			fmt.Fprintln(w, "provisioned. A new key can take a few seconds to work\nnext: hubctl check-store")
		})
	}
}

// applyR2 creates what the config names and the account lacks. It takes the
// admin token for this one run and does not keep it.
func (r *run) applyR2(ctx context.Context, c *config.Config, fromStdin, adopt bool, only ...string) error {
	token := r.Getenv("CLOUDFLARE_API_TOKEN")
	if fromStdin {
		err := r.readSecret(ctx, "admin token (hidden): ", func() (err error) {
			token, err = bufio.NewReader(io.LimitReader(r.Stdin, 4096)).ReadString('\n')
			return err
		})
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return usage("this needs an admin token in $CLOUDFLARE_API_TOKEN or through --admin-token-stdin. It needs the permissions Workers R2 Storage Write and Account API Tokens Write, and it is not kept")
	}
	s, err := config.LoadSecrets(r.dir)
	if err != nil {
		return err
	}
	r2 := &provision.R2{
		API: r.CloudflareAPI, Token: token, Adopt: adopt, Only: only, Log: r.progress,
		Save: func(c *config.Config, s *config.Secrets) error {
			if err := config.SaveSecrets(r.dir, s); err != nil {
				return err
			}
			return config.SaveConfig(r.dir, c)
		},
	}
	return r2.Apply(ctx, c, s)
}

func (r *run) storageKey() func(context.Context) error {
	ref := r.fs.String("ref", "", "the credential's name in hub.json, such as instance or space-home")
	return func(ctx context.Context) error {
		if err := r.need("ref"); err != nil {
			return err
		}
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		known := c.Storage.CredentialRef == *ref
		for _, s := range c.Spaces {
			known = known || s.CredentialRef == *ref
		}
		for _, s := range c.Spares {
			known = known || s.CredentialRef == *ref
		}
		if !known {
			return refused("hub.json names no credential %q", *ref)
		}
		p := plan.New("storage-key")
		p.Add("read a key from standard input and save it as "+*ref, filepath.Join(r.dir, config.SecretsFile), `as JSON with access_key_id and secret_access_key, or account_name and account_key, or credentials_file`)
		if r.dryRun {
			return r.showPlan(p)
		}
		var key config.StorageKey
		dec := json.NewDecoder(io.LimitReader(r.Stdin, 64<<10))
		dec.DisallowUnknownFields()
		err = r.readSecret(ctx, "storage key as JSON (hidden): ", func() error { return dec.Decode(&key) })
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || key == (config.StorageKey{}) {
			return refused("standard input holds no storage key. It takes JSON with access_key_id and secret_access_key, or account_name and account_key, or credentials_file")
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		s.Storage[*ref] = key
		if err := config.SaveSecrets(r.dir, s); err != nil {
			return err
		}
		return r.out(map[string]any{"saved": *ref}, func(w io.Writer) { fmt.Fprintf(w, "saved %s\n", *ref) })
	}
}

// container is one container in a check.
type container struct {
	name  string
	store storage.Store
	// locked is true for a container that holds only locked objects. The
	// contract's checks would leave objects there for good.
	locked bool
	chain  bool
}

func (r *run) containers(ctx context.Context, only string) (*config.Config, []container, error) {
	c, err := r.loadConfig()
	if err != nil {
		return nil, nil, err
	}
	s, err := config.LoadSecrets(r.dir)
	if err != nil {
		return nil, nil, err
	}
	set, err := stores.Open(ctx, c, s)
	if err != nil {
		return nil, nil, coded{ExitRefused, err}
	}
	var out []container
	if only == "" || only == "instance" {
		out = append(out, container{name: "instance", store: set.Instance, chain: true})
	}
	for _, sp := range c.Spaces {
		if only != "" && only != sp.Slug {
			continue
		}
		locked := set.Locked[sp.Slug]
		out = append(out, container{name: sp.Slug, store: set.Spaces[sp.Slug], chain: locked == nil})
		if locked != nil {
			out = append(out, container{name: sp.Slug + " (locked)", store: locked, locked: true, chain: true})
		}
	}
	// The config does not know which space a spare became, so a spare goes
	// by its credential's name.
	for _, sp := range c.Spares {
		if store := set.Spares[sp.Container]; store != nil && (only == "" || only == sp.CredentialRef) {
			out = append(out, container{name: sp.CredentialRef, store: store, chain: true})
		}
	}
	if len(out) == 0 {
		return nil, nil, refused("there is no space named %q", only)
	}
	return c, out, nil
}

// checked is what check-store found in one container.
type checked struct {
	Name      string              `json:"name"`
	Container string              `json:"container"`
	Adapter   string              `json:"adapter"`
	Lock      string              `json:"lock"`
	Passed    []string            `json:"passed"`
	Failed    map[string]string   `json:"failed,omitempty"`
	Locks     []stores.LockResult `json:"locks,omitempty"`
	Gaps      []string            `json:"gaps,omitempty"`
}

func (r *run) checkStore() func(context.Context) error {
	only := r.fs.String("space", "", "check one space, a spare such as spare-1, or instance. Empty checks everything")
	return func(ctx context.Context) error {
		_, all, err := r.containers(ctx, *only)
		if err != nil {
			return err
		}
		if r.dryRun {
			p := plan.New("check-store")
			for _, c := range all {
				d, err := c.store.Describe(ctx)
				if err != nil {
					return err
				}
				if !c.locked {
					p.Add("write, read, list and delete test objects under conformance/", d.Container, "removed again at the end")
				}
				if d.Lock.Kind == "prefix" {
					p.Add("try to overwrite a stored object with its own bytes", d.Container+": "+strings.Join(d.Lock.Prefixes, ", "), "the lock should refuse it")
				}
			}
			return r.showPlan(p)
		}
		var results []checked
		bad := false
		for _, c := range all {
			res, err := checkContainer(ctx, c)
			if err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			bad = bad || len(res.Failed) > 0 || len(res.Gaps) > 0
			results = append(results, res)
		}
		if err := r.out(results, func(w io.Writer) {
			for _, res := range results {
				fmt.Fprintf(w, "%s (%s, %s)\n", res.Name, res.Container, res.Adapter)
				for _, n := range res.Passed {
					fmt.Fprintf(w, "  pass  %s\n", n)
				}
				for n, why := range res.Failed {
					fmt.Fprintf(w, "  FAIL  %s: %s\n", n, why)
				}
				for _, l := range res.Locks {
					fmt.Fprintf(w, "  lock  %s %s\n", l.Prefix, strings.TrimSpace(l.State+". "+l.Note))
				}
				for _, g := range res.Gaps {
					fmt.Fprintf(w, "  GAP   %s\n", g)
				}
			}
		}); err != nil {
			return err
		}
		if bad {
			return coded{ExitGap, errors.New("the store has gaps against the contract")}
		}
		return nil
	}
}

func checkContainer(ctx context.Context, c container) (checked, error) {
	d, err := c.store.Describe(ctx)
	if err != nil {
		return checked{}, err
	}
	res := checked{Name: c.name, Container: d.Container, Adapter: d.Adapter, Lock: d.Lock.Kind, Passed: []string{}, Failed: map[string]string{}}
	if !c.locked {
		prefix, err := conformance.NewPrefix()
		if err != nil {
			return res, err
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		for _, check := range conformance.Checks() {
			if err := check.Run(cctx, c.store, prefix); err != nil {
				res.Failed[check.Name] = err.Error()
			} else {
				res.Passed = append(res.Passed, check.Name)
			}
		}
		clean, cancel2 := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel2()
		if err := conformance.Clean(clean, c.store, prefix); err != nil {
			res.Gaps = append(res.Gaps, "test objects are left under "+prefix+": "+err.Error())
		}
	}
	switch {
	case !c.chain:
	case d.Lock.Kind == "prefix":
		if res.Locks, err = stores.ProbeLock(ctx, c.store, d.Lock.Prefixes); err != nil {
			return res, err
		}
		for _, l := range res.Locks {
			if l.State == "missing" {
				res.Gaps = append(res.Gaps, "the config says "+l.Prefix+" is locked, and the store does not enforce it")
			}
		}
	case d.Lock.Kind == "container":
		res.Locks = append(res.Locks, stores.LockResult{Prefix: "(whole container)", State: "unproven", Note: "taken from the config. hubctl cannot check this store's lock yet"})
	default:
		res.Gaps = append(res.Gaps, "no write-once lock. The audit chain still shows an edit but cannot prevent one")
	}
	return res, nil
}

// verified is what verify-log found in one chain.
type verified struct {
	Chain   string `json:"chain"`
	Records uint64 `json:"records"`
	Break   string `json:"break,omitempty"`
}

func (r *run) verifyLog() func(context.Context) error {
	only := r.fs.String("space", "", "walk one space's chain, or instance. Empty walks every chain")
	return func(ctx context.Context) error {
		_, all, err := r.containers(ctx, *only)
		if err != nil {
			return err
		}
		p := plan.New("verify-log")
		var out []verified
		broken := false
		for _, c := range all {
			if !c.chain {
				continue
			}
			if r.dryRun {
				p.Add("read every audit record", c.name, "changes nothing")
				continue
			}
			n, err := audit.Verify(ctx, c.store)
			v := verified{Chain: c.name, Records: n}
			if errors.Is(err, audit.ErrBroken) {
				broken = true
				v.Break = err.Error()
				v.Records = n - 1
			} else if err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			out = append(out, v)
		}
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := r.out(out, func(w io.Writer) {
			for _, v := range out {
				if v.Break != "" {
					fmt.Fprintf(w, "%s: BROKEN after %d good records: %s\n", v.Chain, v.Records, v.Break)
				} else {
					fmt.Fprintf(w, "%s: %d records, unbroken\n", v.Chain, v.Records)
				}
			}
		}); err != nil {
			return err
		}
		if broken {
			r.reportBreak(ctx, out)
			return coded{ExitGap, errors.New("an audit chain is broken")}
		}
		return nil
	}
}

func (r *run) target(root, unitDir string) (install.Target, error) {
	c, err := r.loadConfig()
	if err != nil {
		return install.Target{}, err
	}
	home := r.Getenv("HOME")
	if home == "" && (root == "" || unitDir == "") {
		return install.Target{}, usage("$HOME is not set. Give --root and --unit-dir")
	}
	t := install.Default(home, c.Instance, r.dir)
	if root != "" {
		t.Root = root
	}
	if unitDir != "" {
		t.UnitDir = unitDir
	}
	for _, p := range []*string{&t.Root, &t.UnitDir} {
		if *p, err = filepath.Abs(*p); err != nil {
			return t, err
		}
	}
	return t, nil
}

func (r *run) printStart(w io.Writer, t install.Target, started bool) {
	if started {
		fmt.Fprintln(w, "the hub was started")
		return
	}
	fmt.Fprintln(w, "the hub was not started. To start it, run the command again with --start, or:")
	for _, c := range t.StartText() {
		fmt.Fprintf(w, "  %s\n", c)
	}
}

func (r *run) install() func(context.Context) error {
	binary := r.fs.String("binary", "", "a local hub binary")
	expect := r.fs.String("expect-sha256", "", "refuse the binary unless its SHA-256 is this")
	start := r.fs.Bool("start", false, "start or restart the hub at the end")
	root := r.fs.String("root", "", "where the binaries go (default ~/.local/share/context-hub/<instance>)")
	unitDir := r.fs.String("unit-dir", "", "where the unit goes (default the user's launchd or systemd folder)")
	return func(ctx context.Context) error {
		if *binary == "" {
			return usage("--binary is required. Installing from a release is not built yet")
		}
		t, err := r.target(*root, *unitDir)
		if err != nil {
			return err
		}
		path, err := filepath.Abs(*binary)
		if err != nil {
			return err
		}
		sum, err := install.Sum(path)
		if err != nil {
			return coded{ExitRefused, err}
		}
		if *expect != "" && !strings.EqualFold(*expect, sum) {
			return refused("the binary's SHA-256 is %s, not the one expected", sum)
		}
		if r.dryRun {
			return r.showPlan(t.PlanInstall(path, sum, *start))
		}
		r.progress("SHA-256 of %s:\n  %s", path, sum)
		if err := t.Install(ctx, path, sum, *start); err != nil {
			return err
		}
		return r.out(map[string]any{"sha256": sum, "unit": t.UnitPath(), "started": *start}, func(w io.Writer) {
			fmt.Fprintf(w, "installed\nunit: %s\n", t.UnitPath())
			r.printStart(w, t, *start)
		})
	}
}

func (r *run) rollback() func(context.Context) error {
	start := r.fs.Bool("start", false, "restart the hub at the end")
	root := r.fs.String("root", "", "where the binaries are (default ~/.local/share/context-hub/<instance>)")
	unitDir := r.fs.String("unit-dir", "", "where the unit is (default the user's launchd or systemd folder)")
	return func(ctx context.Context) error {
		t, err := r.target(*root, *unitDir)
		if err != nil {
			return err
		}
		p, err := t.PlanRollback(*start)
		if err != nil {
			return coded{ExitRefused, err}
		}
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := t.Rollback(ctx, *start); err != nil {
			return err
		}
		return r.out(map[string]any{"plan": p, "started": *start}, func(w io.Writer) {
			fmt.Fprintln(w, "rolled back")
			r.printStart(w, t, *start)
		})
	}
}
