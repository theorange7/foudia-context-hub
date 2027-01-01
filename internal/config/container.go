package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A hub in a container has no config directory. The platform's secret store
// hands it the two files' contents in these variables.
const (
	HubEnv     = "HUB_JSON"
	SecretsEnv = "SECRETS_JSON"
	// WebhookKeyEnv is optional. The owner sets it at the host, and it counts
	// only when the config has webhook_key_on_host.
	WebhookKeyEnv = "ALERT_WEBHOOK_KEY"
)

const (
	// ContainerListen reaches past loopback, because the platform's proxy
	// connects from outside the container. Nothing else can.
	ContainerListen = "0.0.0.0:8080"
	// ContainerSocket is the admin socket in a container. It is not under
	// /run, because Cloudflare mounts an empty /run over the image's own.
	ContainerSocket = "/var/lib/context-hub/admin.sock"
	// ContainerAddressHeader carries the caller's address from the Worker.
	ContainerAddressHeader = "Hub-Client-Address"
)

// ForContainer returns both files' contents as a container's variables. It
// refuses a config that a container could not run.
func ForContainer(c *Config, s *Secrets) (map[string]string, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.PublicURL == "" {
		return nil, errors.New("a hosted hub needs its public_url in hub.json")
	}
	refs := []string{c.Storage.CredentialRef}
	for _, sp := range c.Spaces {
		refs = append(refs, sp.CredentialRef)
	}
	for _, ref := range refs {
		k, ok := s.Storage[ref]
		if !ok {
			return nil, fmt.Errorf("secrets.json has no storage credential named %q. Run hubctl provision first", ref)
		}
		if k.CredentialsFile != "" {
			return nil, errors.New("a storage credential that is a file does not reach a container")
		}
	}
	if c.Auth.SignIn() && s.GitHubClientSecret == "" {
		return nil, errors.New("sign-in is on and secrets.json holds no GitHub client secret. Run hubctl sign-in")
	}
	if !c.Alerts.WebhookKeyOnHost {
		if _, err := c.AlertSender(s); err != nil {
			return nil, err
		}
	}
	hub, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	secrets, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return map[string]string{HubEnv: string(hub), SecretsEnv: string(secrets)}, nil
}

// FromContainer reads what ForContainer wrote, and sets what only a
// container needs.
func FromContainer(getenv func(string) string) (*Config, *Secrets, error) {
	hub, secrets := getenv(HubEnv), getenv(SecretsEnv)
	if hub == "" || secrets == "" {
		return nil, nil, fmt.Errorf("config: %s and %s must both be set", HubEnv, SecretsEnv)
	}
	c := Defaults("")
	if err := decode([]byte(hub), c); err != nil {
		return nil, nil, fmt.Errorf("config: %s: %w", HubEnv, err)
	}
	if err := c.Validate(); err != nil {
		return nil, nil, fmt.Errorf("config: %s: %w", HubEnv, err)
	}
	s := &Secrets{}
	if err := decode([]byte(secrets), s); err != nil {
		// The decoder's message can quote the value, so it is not passed on.
		return nil, nil, fmt.Errorf("config: %s does not parse", SecretsEnv)
	}
	if c.Alerts.WebhookKeyOnHost {
		s.WebhookKey = strings.TrimSpace(getenv(WebhookKeyEnv))
	}
	c.Listen, c.AdminSocket, c.ClientAddressHeader = ContainerListen, ContainerSocket, ContainerAddressHeader
	return c, s, nil
}
