package config_test

import (
	"os"
	"path"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/config"
)

func hosted() (*config.Config, *config.Secrets) {
	c := config.Defaults("demo")
	c.PublicURL = "https://hub.example.com"
	c.Storage = config.Storage{Adapter: "r2", AccountID: strings.Repeat("a", 32), InstanceContainer: "demo-instance", CredentialRef: "instance"}
	c.Spaces = []config.Space{{Slug: "home", Container: "demo-home", CredentialRef: "home"}}
	return c, &config.Secrets{Storage: map[string]config.StorageKey{
		"instance": {AccessKeyID: "a", SecretAccessKey: "made-up-1"}, "home": {AccessKeyID: "b", SecretAccessKey: "made-up-2"}}}
}

func TestContainerRoundTrip(t *testing.T) {
	c, s := hosted()
	vars, err := config.ForContainer(c, s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(vars[config.HubEnv], "made-up") {
		t.Error("the config holds a key")
	}
	got, keys, err := config.FromContainer(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.Listen != config.ContainerListen || got.AdminSocket != config.ContainerSocket || got.ClientAddressHeader != config.ContainerAddressHeader {
		t.Errorf("container settings = %+v", got)
	}
	if got.Spaces[0].Container != "demo-home" || keys.Storage["home"].SecretAccessKey != "made-up-2" || got.Lease.TTL != c.Lease.TTL {
		t.Errorf("lost on the way: %+v", got)
	}
}

func TestContainerRefuses(t *testing.T) {
	for name, change := range map[string]func(*config.Config, *config.Secrets){
		"no public address": func(c *config.Config, _ *config.Secrets) { c.PublicURL = "" },
		"a missing key":     func(_ *config.Config, s *config.Secrets) { delete(s.Storage, "home") },
		"a key file": func(_ *config.Config, s *config.Secrets) {
			s.Storage["home"] = config.StorageKey{CredentialsFile: "/k.json"}
		},
		"no GitHub secret": func(c *config.Config, _ *config.Secrets) { c.Auth.GitHubClientID, c.Auth.GitHubUserID = "x", 1 },
		"no bot token":     func(c *config.Config, _ *config.Secrets) { c.Alerts.TelegramChatID = 1 },
	} {
		c, s := hosted()
		change(c, s)
		if _, err := config.ForContainer(c, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, _, err := config.FromContainer(func(k string) string {
		if k == config.SecretsEnv {
			return `{"storage": "made-up-key"}`
		}
		c, s := hosted()
		vars, _ := config.ForContainer(c, s)
		return vars[k]
	})
	if err == nil || strings.Contains(err.Error(), "made-up") {
		t.Errorf("bad secrets: %v", err)
	}
}

// A host may mount empty directories over these, which would take the socket's
// directory with them.
func TestTheImageKeepsTheSocketsDirectory(t *testing.T) {
	dir := path.Dir(config.ContainerSocket)
	for _, mounted := range []string{"/run/", "/tmp/", "/dev/", "/var/run/"} {
		if strings.HasPrefix(dir+"/", mounted) {
			t.Errorf("the socket is under %s", mounted)
		}
	}
	b, err := os.ReadFile("../../deploy/cloudflare/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), " "+dir+"\n") {
		t.Errorf("the image does not make %s", dir)
	}
}
