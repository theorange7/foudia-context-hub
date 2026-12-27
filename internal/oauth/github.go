package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
)

// Prover proves who is at the browser.
type Prover interface {
	// Begin returns the address to send the browser to. State comes back
	// with the answer, and verifier ties the answer to this request.
	Begin(state, verifier, callback string) string
	// Finish checks the code that came back. It returns ErrNotOwner when
	// the person is somebody else.
	Finish(ctx context.Context, code, verifier, callback string) error
}

// ErrNotOwner means the sign-in worked and the account is not the owner's.
var ErrNotOwner = errors.New("oauth: not the owner's account")

// GitHub proves the owner by the numeric ID of a GitHub account. A login can
// change hands, and the ID cannot. It asks for no permission and drops
// GitHub's token as soon as it has read the ID.
type GitHub struct {
	ClientID     string
	ClientSecret string
	UserID       int64

	// Endpoint and API override GitHub's addresses, for tests.
	Endpoint oauth2.Endpoint
	API      string
	HTTP     *http.Client
}

func (g *GitHub) config(callback string) *oauth2.Config {
	ep := g.Endpoint
	if ep.AuthURL == "" {
		ep = endpoints.GitHub
	}
	return &oauth2.Config{ClientID: g.ClientID, ClientSecret: g.ClientSecret, Endpoint: ep, RedirectURL: callback}
}

// Begin implements Prover.
func (g *GitHub) Begin(state, verifier, callback string) string {
	return g.config(callback).AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "select_account"))
}

// Finish implements Prover. Its errors never quote GitHub's answer.
func (g *GitHub) Finish(ctx context.Context, code, verifier, callback string) error {
	hc := g.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, hc)
	token, err := g.config(callback).Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return errors.New("GitHub did not accept the sign-in")
	}
	api := g.API
	if api == "" {
		api = "https://api.github.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/user", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "context-hub")
	token.SetAuthHeader(req)
	resp, err := hc.Do(req)
	if err != nil {
		return errors.New("GitHub did not answer")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub did not name the account: HTTP %d", resp.StatusCode)
	}
	var user struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&user); err != nil || user.ID == 0 {
		return errors.New("GitHub did not name the account")
	}
	// A zero ID on either side must never match.
	if g.UserID == 0 || user.ID != g.UserID {
		return ErrNotOwner
	}
	return nil
}
