package ctl

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/theorange7/foudia-context-hub/internal/admin"
	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/provision"
)

// spaceAdd gives an instance one more space. The other spaces' containers
// are not looked at.
func (r *run) spaceAdd() func(context.Context) error {
	name := r.fs.String("name", "", "the new space's name, such as work")
	container := r.fs.String("container", "", "the bucket's name. Empty follows the instance's other buckets")
	adopt := r.fs.Bool("adopt", false, "use a bucket that exists already")
	fromStdin := r.fs.Bool("admin-token-stdin", false, "read the admin token from standard input, not from $CLOUDFLARE_API_TOKEN")
	return func(ctx context.Context) error {
		if err := r.need("name"); err != nil {
			return err
		}
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		ref, found := "space-"+*name, false
		for _, sp := range c.Spaces {
			if sp.Slug != *name {
				continue
			}
			// A run that stopped part way left the space without a key, and
			// this one goes on from there.
			_, keyed := s.Storage[sp.CredentialRef]
			if keyed || *container != "" && *container != sp.Container {
				return refused("the instance has a space named %q already", *name)
			}
			ref, found = sp.CredentialRef, true
		}
		if !found {
			if *container == "" {
				base, ok := strings.CutSuffix(c.Storage.InstanceContainer, "instance")
				if !ok {
					return usage("name the new bucket with --container")
				}
				*container = base + "space-" + *name
			}
			c.Spaces = append(c.Spaces, config.Space{Slug: *name, Container: *container, CredentialRef: ref})
		}
		if err := c.Validate(); err != nil {
			return coded{ExitRefused, err}
		}
		p, err := provision.Plan(c, r.name, ref)
		if err != nil {
			return coded{ExitRefused, err}
		}
		p.Add("add the space to the config", filepath.Join(r.dir, config.HubFile), "the hub serves it after a restart, and no agent has access until you grant it")
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := r.applyR2(ctx, c, *fromStdin, *adopt, ref); err != nil {
			saved, lerr := config.LoadConfig(r.dir)
			if lerr == nil && slices.ContainsFunc(saved.Spaces, func(sp config.Space) bool { return sp.Slug == *name }) {
				return fmt.Errorf("%w\nthe space is half made, and the hub cannot restart until it is whole. Run the same command again with --adopt", err)
			}
			return err
		}
		return r.out(map[string]any{"plan": p, "done": true}, func(w io.Writer) {
			fmt.Fprintf(w, "added the space %s. A new key can take a few seconds to work\nnext: hubctl check-store --space %s\nthen restart the hub, or for a hosted one run hubctl cloudflare and deploy again\n", *name, *name)
		})
	}
}

// maxSpares keeps the config small enough for a hosted hub's secret.
const maxSpares = 10

// spaceSpares makes empty buckets ahead of time. After one restart, the hub
// can turn them into spaces without an admin token.
func (r *run) spaceSpares() func(context.Context) error {
	add := r.fs.Int("add", 0, "how many to make, up to 10 at a time")
	adopt := r.fs.Bool("adopt", false, "use a bucket that exists already. The hub passes over one that holds files")
	fromStdin := r.fs.Bool("admin-token-stdin", false, "read the admin token from standard input, not from $CLOUDFLARE_API_TOKEN")
	return func(ctx context.Context) error {
		if *add < 1 || *add > maxSpares {
			return usage("--add must be between 1 and %d", maxSpares)
		}
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		base, ok := strings.CutSuffix(c.Storage.InstanceContainer, "instance")
		if !ok {
			return refused("the instance's bucket does not end in -instance, so hubctl cannot name the spares after it")
		}
		// A run that stopped part way left spares without a key. They are
		// finished first, and count.
		var refs []string
		last := 0
		for _, sp := range c.Spares {
			if n, err := strconv.Atoi(strings.TrimPrefix(sp.CredentialRef, "spare-")); err == nil {
				last = max(last, n)
			}
			if _, keyed := s.Storage[sp.CredentialRef]; !keyed && len(refs) < *add {
				refs = append(refs, sp.CredentialRef)
			}
		}
		for len(refs) < *add {
			last++
			ref := fmt.Sprintf("spare-%d", last)
			c.Spares = append(c.Spares, config.Spare{Container: base + ref, CredentialRef: ref})
			refs = append(refs, ref)
		}
		if err := c.Validate(); err != nil {
			return coded{ExitRefused, err}
		}
		p, err := provision.Plan(c, r.name, refs...)
		if err != nil {
			return coded{ExitRefused, err}
		}
		p.Add("add the spares to the config", filepath.Join(r.dir, config.HubFile), "the hub can use them after a restart")
		if r.dryRun {
			return r.showPlan(p)
		}
		if err := r.applyR2(ctx, c, *fromStdin, *adopt, refs...); err != nil {
			saved, lerr := config.LoadConfig(r.dir)
			if lerr == nil && len(saved.Spares) > 0 && slices.ContainsFunc(saved.Spares, func(sp config.Spare) bool { return slices.Contains(refs, sp.CredentialRef) }) {
				return fmt.Errorf("%w\nsome spares may be half made. The hub leaves those alone. To finish them, run the same command again with --adopt", err)
			}
			return err
		}
		return r.out(map[string]any{"plan": p, "done": true}, func(w io.Writer) {
			fmt.Fprintf(w, "made %d. A new key can take a few seconds to work\nnext: restart the hub, or for a hosted one run hubctl cloudflare and deploy again\nthen: hubctl space use --name <name>, or New space on the page\n", len(refs))
		})
	}
}

func (r *run) spaceUse() func(context.Context) error {
	name := r.fs.String("name", "", "the new space's name, such as garden")
	text := r.fs.String("text", "", "one line on what the space is for. Agents that can use it see it")
	return func(ctx context.Context) error {
		if err := r.need("name"); err != nil {
			return err
		}
		return r.change(ctx, "space-use", admin.Request{Space: *name, Description: *text}, "added the space "+*name)
	}
}

func (r *run) spaceClose() func(context.Context) error {
	name := r.fs.String("name", "", "the space")
	return func(ctx context.Context) error {
		if err := r.need("name"); err != nil {
			return err
		}
		return r.change(ctx, "space-close", admin.Request{Space: *name}, "closed "+*name+". Its files stay")
	}
}

func (r *run) spaceReopen() func(context.Context) error {
	name := r.fs.String("name", "", "the closed space")
	return func(ctx context.Context) error {
		if err := r.need("name"); err != nil {
			return err
		}
		return r.change(ctx, "space-reopen", admin.Request{Space: *name}, "reopened "+*name+". No agent can use it until you grant access")
	}
}

func (r *run) spaceDescribe() func(context.Context) error {
	name := r.fs.String("name", "", "the space")
	text := r.fs.String("text", "", "one line on what the space is for. Agents that can use it see it")
	remove := r.fs.Bool("remove", false, "take the description away")
	return func(ctx context.Context) error {
		if err := r.need("name"); err != nil {
			return err
		}
		if (*text == "") != *remove {
			return usage("give either --text or --remove")
		}
		return r.change(ctx, "describe", admin.Request{Space: *name, Description: *text}, "done")
	}
}

func (r *run) spaces() func(context.Context) error {
	return func(ctx context.Context) error {
		list := []admin.Space{}
		return r.view(ctx, "spaces", admin.Request{}, &list, func(w io.Writer) {
			rows := [][]string{{"SPACE", "STATE", "DESCRIPTION"}}
			for _, s := range list {
				state := "open"
				if s.Closed != nil {
					state = "closed"
				}
				rows = append(rows, []string{s.Name, state, dash(s.Description)})
			}
			table(w, rows...)
		})
	}
}
