package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/alert"
)

func valid() *Config {
	c := Defaults("demo")
	c.Storage = Storage{Adapter: "r2", AccountID: strings.Repeat("ab", 16), InstanceContainer: "demo-instance", CredentialRef: "instance"}
	c.Spaces = []Space{{Slug: "home", Container: "demo-home", CredentialRef: "space-home"}}
	return c
}

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if err := SaveConfig(dir, valid()); err != nil {
		t.Fatal(err)
	}
	if err := SaveSecrets(dir, &Secrets{Storage: map[string]StorageKey{"instance": {AccessKeyID: "id", SecretAccessKey: "key"}}}); err != nil {
		t.Fatal(err)
	}
	c, s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Spaces[0].Container != "demo-home" || s.Storage["instance"].SecretAccessKey != "key" {
		t.Fatalf("loaded %+v", c)
	}
	for _, name := range []string{HubFile, SecretsFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, %v, want 0600", name, info.Mode(), err)
		}
	}
}

func TestLoadRefusesLooseAccess(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if err := SaveConfig(dir, valid()); err != nil {
		t.Fatal(err)
	}
	if err := SaveSecrets(dir, &Secrets{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, SecretsFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "0644") {
		t.Fatalf("err = %v, want a refusal of mode 0644", err)
	}
}

func TestLoadRefusesUnknownFieldsAndHidesSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if err := SaveConfig(dir, valid()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), []byte(`{"storage":{"instance":{"secret_access_key":7}}, "hunter2": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v, want a refusal that does not quote the file", err)
	}
	if err := os.WriteFile(filepath.Join(dir, HubFile), []byte(`{"instanse":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "instanse") {
		t.Fatalf("err = %v, want the unknown field named", err)
	}
}

func TestValidate(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Config){
		"a number for a critical alert": func(c *Config) { c.Alerts.InfoAfter = map[alert.Kind]int{alert.ChainBreak: 2} },
		"a public listen address":       func(c *Config) { c.Listen = "0.0.0.0:8787" },
		"a plain http public URL":       func(c *Config) { c.PublicURL = "http://hub.example.org" },
		"a shared container":            func(c *Config) { c.Spaces[0].Container = c.Storage.InstanceContainer },
		"a shared credential":           func(c *Config) { c.Spaces[0].CredentialRef = c.Storage.CredentialRef },
		"a repeated space": func(c *Config) {
			s := c.Spaces[0]
			s.Container, s.CredentialRef = "other", "other"
			c.Spaces = append(c.Spaces, s)
		},
		"no space":                 func(c *Config) { c.Spaces = nil },
		"an unknown adapter":       func(c *Config) { c.Storage.Adapter = "ftp" },
		"a lease under two beats":  func(c *Config) { c.Lease.TTL = c.Lease.Heartbeat },
		"r2 without an account id": func(c *Config) { c.Storage.AccountID = "" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			c := valid()
			change(c)
			if err := c.Validate(); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestSocketPathLimit(t *testing.T) {
	if _, err := valid().SocketPath("/" + strings.Repeat("d", 120)); err == nil {
		t.Error("accepted a path over the system limit")
	}
}

func TestSignInRules(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"off":          {func(c *Config) { c.PublicURL, c.Auth.GitHubClientID, c.Auth.GitHubUserID = "", "", 0 }, ""},
		"on":           {func(*Config) {}, ""},
		"no user":      {func(c *Config) { c.Auth.GitHubUserID = 0 }, "go together"},
		"minus user":   {func(c *Config) { c.Auth.GitHubUserID = -1 }, "go together"},
		"no app":       {func(c *Config) { c.Auth.GitHubClientID = "" }, "go together"},
		"no address":   {func(c *Config) { c.PublicURL = "" }, "public_url"},
		"with a path":  {func(c *Config) { c.PublicURL = "https://hub.example.org/base" }, "public_url"},
		"with a query": {func(c *Config) { c.PublicURL = "https://hub.example.org?x=1" }, "public_url"},
		"two slashes":  {func(c *Config) { c.PublicURL = "https://hub.example.org//" }, "public_url"},
		"plain http":   {func(c *Config) { c.PublicURL = "http://hub.example.org" }, "public_url"},
		"one slash":    {func(c *Config) { c.PublicURL = "https://hub.example.org/" }, ""},
		"bad client": {func(c *Config) {
			c.Auth.Clients = []SignInClient{{ID: "acme", Name: "Acme", RedirectURIs: []string{"http://app.example.com/"}}}
		}, "https"},
		"taken ID": {func(c *Config) {
			c.Auth.Clients = []SignInClient{{ID: "dyn-acme", Name: "Acme", RedirectURIs: []string{"https://app.example.com/"}}}
		}, "dyn-"},
	} {
		c := valid()
		c.PublicURL, c.Auth.GitHubClientID, c.Auth.GitHubUserID = "https://hub.example.org", "gh-app", 4242
		tt.change(c)
		err := c.Validate()
		if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}
