package ctl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// maxWorkerSecret is what Cloudflare lets one Worker secret hold.
const maxWorkerSecret = 5000

// CloudflareFile is what cf deploy --secrets-file reads.
const CloudflareFile = "cloudflare-secrets.json"

// cloudflare turns the config directory into the secrets of a hosted hub.
func (r *run) cloudflare() func(context.Context) error {
	return func(context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		vars, err := config.ForContainer(c, s)
		if err != nil {
			return coded{ExitRefused, err}
		}
		for name, v := range vars {
			if n := len(name) + len(v); n > maxWorkerSecret {
				return refused("%s is %d bytes, and a Worker secret holds %d", name, n, maxWorkerSecret)
			}
		}
		path := filepath.Join(r.dir, CloudflareFile)
		if r.dryRun {
			p := plan.New("cloudflare")
			p.Add("write the hosted hub's config and secrets", path, "readable by its owner only")
			return r.showPlan(p)
		}
		data, err := json.Marshal(vars)
		if err != nil {
			return err
		}
		// A new file each time, so that its mode is never an older file's.
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
		return r.out(map[string]any{"file": path}, func(w io.Writer) {
			fmt.Fprintf(w, "wrote %s. It holds the instance's keys\nnext, in deploy/cloudflare: npx cf deploy --secrets-file %q\nthen delete the file\n", path, path)
		})
	}
}
