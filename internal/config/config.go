// Package config reads and writes an instance's config directory. The
// directory holds hub.json, which names no secret, and secrets.json.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// File names inside the config directory.
const (
	HubFile     = "hub.json"
	SecretsFile = "secrets.json"
)

// maxSocketPath is the longest Unix socket path macOS accepts.
const maxSocketPath = 103

// Duration is a time.Duration written as text, such as "30m".
type Duration time.Duration

// MarshalJSON writes the duration as text.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON reads a duration from text.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`a duration is text such as "30m"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Lock is the write-once protection that provisioning set up.
type Lock struct {
	Kind      string   `json:"kind"`
	Prefixes  []string `json:"prefixes,omitempty"`
	Removable bool     `json:"removable,omitempty"`
}

// Storage returns the lock in the storage contract's terms.
func (l *Lock) Storage() storage.Lock {
	if l == nil {
		return storage.Lock{Kind: "none"}
	}
	return storage.Lock{Kind: l.Kind, Prefixes: l.Prefixes, Removable: l.Removable}
}

// Storage says where the instance keeps its state.
type Storage struct {
	// Adapter is r2, s3, gcs or azure.
	Adapter string `json:"adapter"`
	// AccountID is the Cloudflare account, for r2.
	AccountID string `json:"account_id,omitempty"`
	// Jurisdiction is the R2 jurisdiction, such as eu. Empty is the default.
	Jurisdiction string `json:"jurisdiction,omitempty"`
	// Endpoint overrides the service address.
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	// ChecksumMode is empty or when_required.
	ChecksumMode string `json:"checksum_mode,omitempty"`

	InstanceContainer string `json:"instance_container"`
	CredentialRef     string `json:"credential_ref"`
	Lock              *Lock  `json:"lock,omitempty"`
}

// Space binds one space to its container and its own credential.
type Space struct {
	Slug      string `json:"slug"`
	Container string `json:"container"`
	// LockedContainer holds the content copies and the audit chain on a
	// store that cannot lock a prefix.
	LockedContainer string `json:"locked_container,omitempty"`
	CredentialRef   string `json:"credential_ref"`
	Lock            *Lock  `json:"lock,omitempty"`
}

// Spare is an empty container that waits to become a space. The hub gives it
// a name while it runs, and keeps the name in the instance container.
type Spare struct {
	Container     string `json:"container"`
	CredentialRef string `json:"credential_ref"`
	Lock          *Lock  `json:"lock,omitempty"`
}

// Auth says who may sign in through a browser, and for how long. Sign-in is
// off until the GitHub app and the owner's account are both set.
type Auth struct {
	GitHubClientID string `json:"github_client_id,omitempty"`
	// GitHubUserID is the owner's numeric account ID. A login can change
	// hands, and the ID cannot.
	GitHubUserID int64 `json:"github_user_id,omitempty"`
	// Clients are registered by hand. Others name themselves by a metadata
	// document.
	Clients []SignInClient `json:"clients,omitempty"`
	// AllowRegistration lets a client register itself.
	AllowRegistration bool `json:"dcr_enabled"`

	AccessTTL  Duration `json:"access_ttl"`
	RefreshTTL Duration `json:"refresh_ttl"`
	CuratorTTL Duration `json:"curator_ttl"`
}

// SignInClient is a client the owner registered.
type SignInClient struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// SignIn reports whether browser sign-in is on.
func (a Auth) SignIn() bool { return a.GitHubClientID != "" }

// Issuer is the public address with no slash at the end.
func (c *Config) Issuer() string { return strings.TrimRight(c.PublicURL, "/") }

// Config is hub.json.
type Config struct {
	Instance  string `json:"instance"`
	Listen    string `json:"listen"`
	PublicURL string `json:"public_url,omitempty"`
	// AdminSocket is where hubctl reaches the hub. A relative path is
	// inside the config directory.
	AdminSocket string `json:"admin_socket"`
	// ClientAddressHeader names the header in which a local proxy or tunnel
	// puts the caller's address. It is read only from a loopback peer.
	ClientAddressHeader string  `json:"client_address_header,omitempty"`
	Storage             Storage `json:"storage"`
	Spaces              []Space `json:"spaces"`
	Spares              []Spare `json:"spares,omitempty"`
	Auth                Auth    `json:"auth"`
	Sessions            struct {
		IdleTimeout Duration `json:"idle_timeout"`
	} `json:"sessions"`
	Lease struct {
		TTL       Duration `json:"ttl"`
		Heartbeat Duration `json:"heartbeat"`
	} `json:"lease"`
	Limits    Limits   `json:"limits"`
	Alerts    Alerts   `json:"alerts"`
	FlagWords []string `json:"flag_words"`
}

// Limits are counts per minute, except DenialBurst, which is a count within
// ten minutes. Zero takes the default.
type Limits struct {
	PerCredential    int `json:"per_credential"`
	PerAddressSignin int `json:"per_address_signin"`
	RateSpike        int `json:"rate_spike"`
	DenialBurst      int `json:"denial_burst"`
}

// Alerts says where alerts go. They always go to the log.
type Alerts struct {
	// TelegramChatID turns on delivery through a Telegram bot. The bot's
	// token is in secrets.json.
	TelegramChatID int64 `json:"telegram_chat_id,omitempty"`
	// TelegramAPI overrides the Bot API's address, for a server of your own.
	TelegramAPI string `json:"telegram_api,omitempty"`
	// WebhookURL turns on delivery to a webhook instead. Its key is in
	// secrets.json.
	WebhookURL string `json:"webhook_url,omitempty"`
	// WebhookKeyOnHost says that the owner gave the webhook's key to the
	// host's secret store as ALERT_WEBHOOK_KEY, and secrets.json has none.
	WebhookKeyOnHost bool `json:"webhook_key_on_host,omitempty"`
	// InfoAfter is how many events within an hour send an info alert, by
	// alert. 0 keeps it in the log. What is not listed takes its default.
	InfoAfter map[alert.Kind]int `json:"info_after,omitempty"`
}

// StorageKey is one runtime storage credential.
type StorageKey struct {
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	// AccountName and AccountKey are for azure.
	AccountName string `json:"account_name,omitempty"`
	AccountKey  string `json:"account_key,omitempty"`
	// CredentialsFile is a service account key file, for gcs.
	CredentialsFile string `json:"credentials_file,omitempty"`
}

// Secrets is secrets.json.
type Secrets struct {
	Storage map[string]StorageKey `json:"storage"`
	// GitHubClientSecret belongs to the app that proves the owner.
	GitHubClientSecret string `json:"github_client_secret,omitempty"`
	// TelegramToken belongs to the bot that sends alerts.
	TelegramToken string `json:"telegram_bot_token,omitempty"`
	// WebhookKey goes to the alert webhook as a bearer token.
	WebhookKey string `json:"alert_webhook_key,omitempty"`
}

// Defaults returns a config with every default set.
func Defaults(instance string) *Config {
	c := &Config{Instance: instance, Listen: "127.0.0.1:8787", AdminSocket: "admin.sock", Spaces: []Space{}, FlagWords: []string{}}
	c.Auth.AccessTTL = Duration(time.Hour)
	c.Auth.RefreshTTL = Duration(30 * 24 * time.Hour)
	c.Auth.CuratorTTL = Duration(time.Hour)
	c.Sessions.IdleTimeout = Duration(30 * time.Minute)
	c.Lease.TTL = Duration(time.Minute)
	c.Lease.Heartbeat = Duration(20 * time.Second)
	c.Limits = Limits{PerCredential: 300, PerAddressSignin: 60, RateSpike: 600, DenialBurst: 10}
	return c
}

var containerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
var clientIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)
var accountPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Validate checks the config on its own, without reaching the store.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !notebook.SlugPattern.MatchString(c.Instance) {
		bad("instance must be a slug such as personal")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		bad("listen must be a loopback address and port, such as 127.0.0.1:8787. A tunnel or proxy supplies the public address")
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			bad("public_url must be an https address with nothing after the host")
		}
	}
	if c.AdminSocket == "" {
		bad("admin_socket is required")
	}
	switch c.Storage.Adapter {
	case "r2":
		if c.Storage.Endpoint == "" && !accountPattern.MatchString(c.Storage.AccountID) {
			bad("r2 needs account_id, 32 hex characters")
		}
	case "s3":
		if c.Storage.Region == "" {
			bad("s3 needs a region")
		}
	case "azure":
		if c.Storage.Endpoint == "" {
			bad("azure needs an endpoint, the account's blob address")
		}
	case "gcs":
	default:
		bad("storage adapter must be r2, s3, gcs or azure")
	}
	if c.Storage.ChecksumMode != "" && c.Storage.ChecksumMode != "when_required" {
		bad("checksum_mode must be empty or when_required")
	}
	c.Auth.validate(c.PublicURL, bad)
	if l := c.Limits; l.PerCredential < 0 || l.PerAddressSignin < 0 || l.RateSpike < 0 || l.DenialBurst < 0 {
		bad("every limit must be positive, or 0 for its default")
	}
	if c.Alerts.TelegramAPI != "" {
		if err := alert.CheckTelegramAPI(c.Alerts.TelegramAPI); err != nil {
			bad("telegram_api: %v", err)
		}
	}
	if err := alert.CheckInfoAfter(c.Alerts.InfoAfter); err != nil {
		bad("info_after: %v", err)
	}
	if c.Alerts.WebhookKeyOnHost && c.Alerts.WebhookURL == "" {
		bad("webhook_key_on_host goes with a webhook_url")
	}
	if c.Alerts.WebhookURL != "" {
		if err := alert.CheckWebhookURL(c.Alerts.WebhookURL); err != nil {
			bad("webhook_url: %v", err)
		}
		if c.Alerts.TelegramChatID != 0 {
			bad("alerts go to a webhook or to Telegram, not to both")
		}
	}
	if c.Auth.AccessTTL <= 0 || c.Auth.RefreshTTL < c.Auth.AccessTTL || c.Auth.CuratorTTL <= 0 || c.Sessions.IdleTimeout <= 0 || c.Lease.Heartbeat <= 0 || c.Lease.TTL < 2*c.Lease.Heartbeat {
		bad("every duration must be positive, refresh_ttl at least access_ttl, and the lease ttl at least twice its heartbeat")
	}

	containers, refs, slugs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	container := func(what, name string) {
		if !containerPattern.MatchString(name) {
			bad("%s: container %q is not a valid name", what, name)
		} else if containers[name] {
			bad("%s: container %q is already in use. Each space has its own", what, name)
		}
		containers[name] = true
	}
	ref := func(what, name string) {
		if name == "" || refs[name] {
			bad("%s: credential_ref must be set and used once. Each space has its own credential", what)
		}
		refs[name] = true
	}
	container("instance", c.Storage.InstanceContainer)
	ref("instance", c.Storage.CredentialRef)
	if len(c.Spaces) == 0 {
		bad("at least one space is required")
	}
	for _, s := range c.Spaces {
		what := "space " + s.Slug
		if !notebook.SlugPattern.MatchString(s.Slug) || slugs[s.Slug] {
			bad("%s: the slug must be valid and used once", what)
		}
		slugs[s.Slug] = true
		container(what, s.Container)
		if s.LockedContainer != "" {
			container(what, s.LockedContainer)
		}
		ref(what, s.CredentialRef)
	}
	for _, s := range c.Spares {
		container("spare "+s.Container, s.Container)
		ref("spare "+s.Container, s.CredentialRef)
	}
	return errors.Join(errs...)
}

func (a Auth) validate(publicURL string, bad func(string, ...any)) {
	if a.GitHubUserID < 0 || (a.GitHubClientID == "") != (a.GitHubUserID == 0) {
		bad("github_client_id and github_user_id go together. The user ID is the number GitHub gives the account")
	}
	if a.SignIn() && publicURL == "" {
		bad("sign-in needs a public_url, because a browser and the client both have to reach the hub")
	}
	seen := map[string]bool{}
	for _, c := range a.Clients {
		if !clientIDPattern.MatchString(c.ID) || seen[c.ID] || strings.HasPrefix(c.ID, "dyn-") {
			bad("client %q: the ID must be a slug, used once, and not start with dyn-", c.ID)
		}
		seen[c.ID] = true
		if c.Name == "" || len(c.RedirectURIs) == 0 {
			bad("client %q: a name and at least one redirect address are required", c.ID)
		}
		for _, r := range c.RedirectURIs {
			if err := oauth.CheckRedirect(r); err != nil {
				bad("client %q: %v", c.ID, err)
			}
		}
	}
}

// AlertSender returns what delivers alerts, or nil when they go to the log
// only.
func (c *Config) AlertSender(s *Secrets) (alert.Sender, error) {
	switch {
	case c.Alerts.WebhookURL != "":
		if c.Alerts.WebhookKeyOnHost {
			if err := alert.CheckWebhookKey(s.WebhookKey); err != nil {
				return nil, fmt.Errorf("the key in the host's %s: %w", WebhookKeyEnv, err)
			}
		}
		if s.WebhookKey == "" {
			return nil, errors.New("alerts are on and secrets.json holds no webhook key. Run hubctl alerts --webhook-url")
		}
		return &alert.Webhook{URL: c.Alerts.WebhookURL, Key: s.WebhookKey}, nil
	case c.Alerts.TelegramChatID == 0:
		return nil, nil
	case s.TelegramToken == "":
		return nil, errors.New("alerts are on and secrets.json holds no Telegram bot token. Run hubctl alerts")
	}
	return &alert.Telegram{Token: s.TelegramToken, ChatID: c.Alerts.TelegramChatID, API: c.Alerts.TelegramAPI}, nil
}

// AlertState is the file that remembers when each alert was last sent.
const AlertState = "alerts.state.json"

// S3Endpoint returns the address of an S3 or R2 store.
func (s Storage) S3Endpoint() string {
	if s.Endpoint != "" || s.Adapter != "r2" {
		return s.Endpoint
	}
	host := s.AccountID
	if s.Jurisdiction != "" {
		host += "." + s.Jurisdiction
	}
	return "https://" + host + ".r2.cloudflarestorage.com"
}

// SocketPath returns the admin socket's full path.
func (c *Config) SocketPath(dir string) (string, error) {
	p := c.AdminSocket
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	if len(p) > maxSocketPath {
		return "", fmt.Errorf("config: the admin socket path is %d characters, over the system limit of %d. Set admin_socket to a shorter absolute path", len(p), maxSocketPath)
	}
	return p, nil
}

func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text after the end of the JSON")
	}
	return nil
}

// checkPrivate refuses a path that other users can read.
func checkPrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("config: %s has mode %04o. Only its owner may have access: run chmod go-rwx on it", path, perm)
	}
	return nil
}

// Load reads and checks both files.
func Load(dir string) (*Config, *Secrets, error) {
	c, err := LoadConfig(dir)
	if err != nil {
		return nil, nil, err
	}
	s, err := LoadSecrets(dir)
	return c, s, err
}

// LoadConfig reads and checks hub.json.
func LoadConfig(dir string) (*Config, error) {
	if err := checkPrivate(dir); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, HubFile))
	if err != nil {
		return nil, err
	}
	c := Defaults("")
	if err := decode(data, c); err != nil {
		return nil, fmt.Errorf("config: %s: %w", HubFile, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %s: %w", HubFile, err)
	}
	return c, nil
}

// LoadSecrets reads secrets.json. A missing file is an empty set.
func LoadSecrets(dir string) (*Secrets, error) {
	s := &Secrets{Storage: map[string]StorageKey{}}
	path := filepath.Join(dir, SecretsFile)
	if err := checkPrivate(path); errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := decode(data, s); err != nil {
		// The decoder's message can quote the file, so it is not passed on.
		return nil, fmt.Errorf("config: %s does not parse", SecretsFile)
	}
	if s.Storage == nil {
		s.Storage = map[string]StorageKey{}
	}
	return s, nil
}

// SaveConfig writes hub.json.
func SaveConfig(dir string, c *Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return save(dir, HubFile, c)
}

// SaveSecrets writes secrets.json.
func SaveSecrets(dir string, s *Secrets) error { return save(dir, SecretsFile, s) }

// save replaces a file in one step, with owner-only access throughout.
func save(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkPrivate(dir); err != nil {
		return err
	}
	// CreateTemp makes the file with mode 0600.
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
