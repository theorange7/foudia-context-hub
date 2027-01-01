// Package provision creates an instance's containers, their locks and one
// runtime credential for each.
//
// The admin credential it uses is held in memory for one run. It is never
// written to disk.
package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// DefaultAPI is Cloudflare's management API.
const DefaultAPI = "https://api.cloudflare.com/client/v4"

// itemWrite is the permission group that reads and writes objects in named
// buckets and can change nothing about the buckets themselves.
const itemWrite = "Workers R2 Storage Bucket Item Write"

// ErrUnsupported means hubctl cannot provision this adapter yet.
var ErrUnsupported = errors.New("hubctl provisions r2 only so far. For this store, create the containers yourself and load each key with hubctl storage-key")

// target is one container to provision.
type target struct {
	what      string
	container string
	ref       string
	prefixes  []string
	setLock   func(*config.Lock)
}

func targets(c *config.Config, only []string) []target {
	out := []target{{
		what: "instance", container: c.Storage.InstanceContainer, ref: c.Storage.CredentialRef,
		prefixes: []string{"audit/"}, setLock: func(l *config.Lock) { c.Storage.Lock = l },
	}}
	for i := range c.Spaces {
		s := &c.Spaces[i]
		out = append(out, target{
			what: "space " + s.Slug, container: s.Container, ref: s.CredentialRef,
			prefixes: []string{"audit/", "copies/"}, setLock: func(l *config.Lock) { s.Lock = l },
		})
	}
	for i := range c.Spares {
		s := &c.Spares[i]
		out = append(out, target{
			what: "spare " + s.Container, container: s.Container, ref: s.CredentialRef,
			prefixes: []string{"audit/", "copies/"}, setLock: func(l *config.Lock) { s.Lock = l },
		})
	}
	if len(only) > 0 {
		out = slices.DeleteFunc(out, func(t target) bool { return !slices.Contains(only, t.ref) })
	}
	return out
}

// Plan says what Apply will do. It reaches no service.
func Plan(c *config.Config, command string, only ...string) (*plan.Plan, error) {
	if c.Storage.Adapter != "r2" {
		return nil, ErrUnsupported
	}
	p := plan.New(command)
	for _, t := range targets(c, only) {
		p.Add("create the R2 bucket if it is missing", t.container, "for the "+t.what)
		p.Add("lock against overwrite and delete, with no end date", t.container+": "+strings.Join(t.prefixes, ", "), "an account admin can remove the rule later")
		p.Add("create an account API token for objects in this bucket only", tokenName(c, t), "skipped when secrets.json already holds "+t.ref+". The key goes to secrets.json")
	}
	return p, nil
}

func tokenName(c *config.Config, t target) string { return "context-hub " + c.Instance + " " + t.ref }

// R2 provisions Cloudflare R2.
type R2 struct {
	// API overrides the management API's address, for tests.
	API   string
	Token string
	// Adopt lets Apply use a bucket that exists already.
	Adopt bool
	// Only limits Apply to the container of one credential_ref. Empty is all.
	Only []string
	// Save stores the config and the secrets after each change, so an
	// interrupted run loses no credential.
	Save func(*config.Config, *config.Secrets) error
	// Log reports each finished step.
	Log func(format string, args ...any)
}

type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("Cloudflare answered %d: %s", e.status, e.message)
}

var httpClient = &http.Client{Timeout: 60 * time.Second}

func (r *R2) call(ctx context.Context, c *config.Config, method, path string, in, out any) error {
	base := r.API
	if base == "" {
		base = DefaultAPI
	}
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+"/accounts/"+c.Storage.AccountID+"/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.Token)
	req.Header.Set("Content-Type", "application/json")
	if c.Storage.Jurisdiction != "" && strings.HasPrefix(path, "r2/") {
		req.Header.Set("cf-r2-jurisdiction", c.Storage.Jurisdiction)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &env); err != nil || !env.Success || resp.StatusCode >= 300 {
		e := &apiError{status: resp.StatusCode, message: "no reason given"}
		if len(env.Errors) > 0 {
			e.message = env.Errors[0].Message
		}
		return e
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

type lockRule struct {
	ID        string          `json:"id"`
	Enabled   bool            `json:"enabled"`
	Prefix    string          `json:"prefix"`
	Condition json.RawMessage `json:"condition"`
}

func ruleID(prefix string) string { return "context-hub-" + strings.TrimSuffix(prefix, "/") }

// Apply carries out the plan. It is safe to run again.
func (r *R2) Apply(ctx context.Context, c *config.Config, s *config.Secrets) error {
	if c.Storage.Adapter != "r2" {
		return ErrUnsupported
	}
	// Look at everything first, so a refusal comes before any change.
	exists := map[string]bool{}
	needToken := false
	for _, t := range targets(c, r.Only) {
		err := r.call(ctx, c, http.MethodGet, "r2/buckets/"+url.PathEscape(t.container), nil, nil)
		var ae *apiError
		switch {
		case err == nil:
			exists[t.container] = true
		case errors.As(err, &ae) && ae.status == http.StatusNotFound:
		default:
			return fmt.Errorf("look up bucket %s: %w", t.container, err)
		}
		_, have := s.Storage[t.ref]
		needToken = needToken || !have
		if exists[t.container] && !have && !r.Adopt {
			return fmt.Errorf("bucket %s exists already and this instance holds no key for it. If it is yours to use, run again with --adopt", t.container)
		}
	}
	group := ""
	if needToken {
		var groups []struct{ ID, Name string }
		if err := r.call(ctx, c, http.MethodGet, "tokens/permission_groups", nil, &groups); err != nil {
			return fmt.Errorf("list permission groups: %w", err)
		}
		for _, g := range groups {
			if g.Name == itemWrite {
				group = g.ID
			}
		}
		if group == "" {
			return fmt.Errorf("the account has no permission group named %q", itemWrite)
		}
	}

	for _, t := range targets(c, r.Only) {
		if exists[t.container] {
			r.Log("bucket %s: kept", t.container)
		} else {
			if err := r.call(ctx, c, http.MethodPost, "r2/buckets", map[string]string{"name": t.container}, nil); err != nil {
				return fmt.Errorf("create bucket %s: %w", t.container, err)
			}
			r.Log("bucket %s: created", t.container)
		}
		if err := r.lock(ctx, c, t); err != nil {
			return fmt.Errorf("lock bucket %s: %w", t.container, err)
		}
		t.setLock(&config.Lock{Kind: "prefix", Prefixes: t.prefixes, Removable: true})
		if err := r.Save(c, s); err != nil {
			return err
		}
		r.Log("bucket %s: locked under %s", t.container, strings.Join(t.prefixes, " and "))
		if _, have := s.Storage[t.ref]; have {
			r.Log("key %s: kept", t.ref)
			continue
		}
		if err := r.key(ctx, c, s, t, group); err != nil {
			return err
		}
		r.Log("key %s: created and saved to %s", t.ref, config.SecretsFile)
	}
	return nil
}

// lock adds the hub's rules and leaves any other rule on the bucket alone.
func (r *R2) lock(ctx context.Context, c *config.Config, t target) error {
	path := "r2/buckets/" + url.PathEscape(t.container) + "/lock"
	var have struct{ Rules []lockRule }
	if err := r.call(ctx, c, http.MethodGet, path, nil, &have); err != nil {
		return err
	}
	ours := map[string]bool{}
	rules := []lockRule{}
	for _, p := range t.prefixes {
		ours[ruleID(p)] = true
		rules = append(rules, lockRule{ID: ruleID(p), Enabled: true, Prefix: p, Condition: json.RawMessage(`{"type":"Indefinite"}`)})
	}
	for _, old := range have.Rules {
		if !ours[old.ID] {
			rules = append(rules, old)
		}
	}
	return r.call(ctx, c, http.MethodPut, path, map[string]any{"rules": rules}, nil)
}

func bucketResource(c *config.Config, container string) string {
	jurisdiction := c.Storage.Jurisdiction
	if jurisdiction == "" {
		jurisdiction = "default"
	}
	return "com.cloudflare.edge.r2.bucket." + c.Storage.AccountID + "_" + jurisdiction + "_" + container
}

func (r *R2) key(ctx context.Context, c *config.Config, s *config.Secrets, t target, group string) error {
	var token struct{ ID, Value string }
	err := r.call(ctx, c, http.MethodPost, "tokens", map[string]any{
		"name": tokenName(c, t),
		"policies": []map[string]any{{
			"effect":            "allow",
			"resources":         map[string]string{bucketResource(c, t.container): "*"},
			"permission_groups": []map[string]string{{"id": group}},
		}},
	}, &token)
	if err != nil {
		return fmt.Errorf("create the key for bucket %s: %w", t.container, err)
	}
	// R2's S3 API takes the token's ID as the key ID and the SHA-256 of its
	// value as the secret.
	sum := sha256.Sum256([]byte(token.Value))
	s.Storage[t.ref] = config.StorageKey{AccessKeyID: token.ID, SecretAccessKey: hex.EncodeToString(sum[:])}
	if err := r.Save(c, s); err != nil {
		return fmt.Errorf("token %s was created but its key could not be saved. Delete that token in the Cloudflare dashboard: %w", token.ID, err)
	}
	return nil
}

// Terraform renders the same work as a Terraform file.
func Terraform(c *config.Config) (string, error) {
	if c.Storage.Adapter != "r2" {
		return "", ErrUnsupported
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# Written by hubctl provision --terraform for the instance %s.
# Terraform keeps the token values in its state, so keep the state private.
# After apply, load each key with: hubctl storage-key --ref <name>

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

data "cloudflare_account_api_token_permission_groups_list" "item_write" {
  account_id = %q
  name       = %q
}
`, c.Instance, c.Storage.AccountID, url.PathEscape(itemWrite))
	for _, t := range targets(c, nil) {
		id := strings.NewReplacer("-", "_", ".", "_").Replace(t.ref)
		jurisdiction := ""
		if c.Storage.Jurisdiction != "" {
			jurisdiction = fmt.Sprintf("  jurisdiction = %q\n", c.Storage.Jurisdiction)
		}
		fmt.Fprintf(&b, "\nresource \"cloudflare_r2_bucket\" %q {\n  account_id = %q\n  name       = %q\n%s}\n", id, c.Storage.AccountID, t.container, jurisdiction)
		fmt.Fprintf(&b, "\nresource \"cloudflare_r2_bucket_lock\" %q {\n  account_id  = %q\n  bucket_name = cloudflare_r2_bucket.%s.name\n%s  rules = [\n", id, c.Storage.AccountID, id, jurisdiction)
		for _, p := range t.prefixes {
			fmt.Fprintf(&b, "    { id = %q, enabled = true, prefix = %q, condition = { type = \"Indefinite\" } },\n", ruleID(p), p)
		}
		b.WriteString("  ]\n}\n")
		fmt.Fprintf(&b, `
resource "cloudflare_account_token" %q {
  account_id = %q
  name       = %q
  policies = [{
    effect            = "allow"
    permission_groups = [{ id = data.cloudflare_account_api_token_permission_groups_list.item_write.result[0].id }]
    resources         = jsonencode({ %q = "*" })
  }]
}

output %q {
  sensitive = true
  value = {
    access_key_id     = cloudflare_account_token.%s.id
    secret_access_key = sha256(cloudflare_account_token.%s.value)
  }
}
`, id, c.Storage.AccountID, tokenName(c, t), bucketResource(c, t.container), id, id, id)
	}
	return b.String(), nil
}
