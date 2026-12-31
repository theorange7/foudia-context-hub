package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// webhookService names the sender in every webhook message.
const webhookService = "context-hub"

// CheckWebhookURL reports whether an address may receive alerts and the key.
func CheckWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" && u.User == nil && u.Fragment == "" && safeScheme(u) {
		return nil
	}
	return errors.New("the webhook address must be https, or http on this computer")
}

// CheckWebhookKey reports whether a key can be sent as a bearer token.
func CheckWebhookKey(key string) error {
	if len(key) < 8 || len(key) > 2000 {
		return errors.New("the webhook key must have 8 to 2000 characters")
	}
	for _, r := range key {
		if r <= ' ' || r > '~' {
			return errors.New("the webhook key must be the key alone, with no space and no Bearer in front")
		}
	}
	return nil
}

// Webhook posts each message as JSON, with the key as a bearer token.
type Webhook struct {
	URL string
	Key string
	// HTTP overrides the client.
	HTTP *http.Client
}

// Send delivers one message. Any 2xx answer means that it arrived. No error
// holds the address, the key or the answer's text: some services put a
// secret in the address, and the answer is a stranger's text.
func (w *Webhook) Send(ctx context.Context, m Message) error {
	fail := func(permanent bool, format string, args ...any) *SendError {
		return &SendError{Permanent: permanent, text: "webhook: " + fmt.Sprintf(format, args...)}
	}
	body, err := json.Marshal(map[string]any{
		"service": webhookService, "severity": m.Severity, "alert": m.Kind, "test": m.Test, "message": m.Text,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return fail(true, "the address does not parse")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+w.Key)
	hc := w.HTTP
	if hc == nil {
		hc = sendHTTP
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fail(false, "%v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	code := resp.StatusCode
	if code >= 200 && code < 300 {
		return nil
	}
	again := code >= 500 || code == http.StatusTooManyRequests || code == http.StatusRequestTimeout
	se := fail(!again, "it answered with status %d", code)
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		se = fail(true, "it refused the key (status %d)", code)
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 86400 {
		se.RetryAfter = time.Duration(s) * time.Second
	}
	return se
}
