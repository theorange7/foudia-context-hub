package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Client is a program that can ask for a sign-in. Every client is public: it
// holds no secret, and PKCE ties a code to the program that asked for it.
type Client struct {
	ID           string   `json:"client_id"`
	Name         string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	// Dynamic marks a client that registered itself.
	Dynamic bool      `json:"dynamic,omitempty"`
	Seen    time.Time `json:"seen,omitzero"`
}

func (c Client) allows(redirect string) bool {
	for _, have := range c.RedirectURIs {
		if matchRedirect(have, redirect) {
			return true
		}
	}
	return false
}

// hostPattern keeps a host to letters a host name has. The owner reads the
// host on the picker, and url.Parse lets far stranger ones through.
var hostPattern = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[::1\])(:[0-9]{1,5})?$`)

// CheckRedirect reports whether an address may receive a code: https, or
// plain http to a loopback name.
func CheckRedirect(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || len(raw) > 1000:
		return errors.New("the redirect address does not parse")
	case !hostPattern.MatchString(u.Host) || u.User != nil || strings.Contains(raw, "#"):
		return errors.New("the redirect address needs a host, and no user or fragment")
	case u.Scheme == "https", u.Scheme == "http" && loopbackHost(u.Hostname()):
		return nil
	}
	return errors.New("the redirect address must be https, or http to localhost")
}

func loopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// matchRedirect compares two addresses exactly, except that a loopback
// address matches on any port. A local program listens where it can.
func matchRedirect(registered, given string) bool {
	if registered == given {
		return true
	}
	a, errA := url.Parse(registered)
	b, errB := url.Parse(given)
	if errA != nil || errB != nil || a.Scheme != "http" || b.Scheme != "http" || !loopbackHost(b.Hostname()) {
		return false
	}
	return a.Hostname() == b.Hostname() && a.EscapedPath() == b.EscapedPath() && a.RawQuery == b.RawQuery
}

// cleanName makes a client's own name safe to show. It is what the client
// claims, so the page shows the address beside it.
func cleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, name))
	if r := []rune(name); len(r) > 60 {
		name = string(r[:60])
	}
	return name
}

func isDocument(clientID string) bool { return strings.HasPrefix(clientID, "https://") }

// checkDocumentURL applies the client metadata document rules for a URL
// that serves as a client ID.
func checkDocumentURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 500 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.Contains(raw, "#") || strings.Trim(u.Path, "/") == "" {
		return errors.New("the client ID is not an https address with a path")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("the client ID's path has a dot segment")
		}
	}
	return nil
}

const maxDocument = 16 << 10

// parseDocument reads a client metadata document that was served at id.
func parseDocument(id string, data []byte) (Client, error) {
	var doc struct {
		ClientID     string   `json:"client_id"`
		Name         string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
		Secret       string   `json:"client_secret"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Client{}, errors.New("the client's document does not parse")
	}
	c := Client{ID: id, Name: cleanName(doc.Name)}
	switch {
	case doc.ClientID != id:
		return Client{}, errors.New("the client's document names another client")
	case c.Name == "":
		return Client{}, errors.New("the client's document has no name")
	case doc.Secret != "" || (doc.AuthMethod != "" && doc.AuthMethod != "none"):
		return Client{}, errors.New("the client's document asks for a client secret or key, which the hub does not support")
	}
	for _, r := range doc.RedirectURIs {
		if CheckRedirect(r) == nil {
			c.RedirectURIs = append(c.RedirectURIs, r)
		}
	}
	if len(c.RedirectURIs) == 0 {
		return Client{}, errors.New("the client's document has no redirect address the hub accepts")
	}
	return c, nil
}

// blocked holds ranges that are not on the public internet and that
// netip.Addr does not name.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// PublicHTTP returns an HTTP client for addresses that a stranger chose. It
// follows no redirect, uses no proxy, and checks the address it is about to
// connect to, so a name cannot resolve to one address for the check and to
// another for the request.
func PublicHTTP() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !publicAddress(ap.Addr()) || ap.Port() != 443 {
			return errors.New("the address is not on the public internet")
		}
		return nil
	}}
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DialContext: dialer.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second, ForceAttemptHTTP2: true},
	}
}

// fetchDocument reads the document a client ID points at.
func fetchDocument(ctx context.Context, hc *http.Client, id string) (Client, error) {
	if err := checkDocumentURL(id); err != nil {
		return Client{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return Client{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "context-hub")
	resp, err := hc.Do(req)
	if err != nil {
		return Client{}, fmt.Errorf("the client's document could not be read: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Client{}, fmt.Errorf("the client's document could not be read: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil {
		return Client{}, fmt.Errorf("the client's document could not be read: %w", err)
	}
	if len(data) > maxDocument {
		return Client{}, errors.New("the client's document is too large")
	}
	return parseDocument(id, data)
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
