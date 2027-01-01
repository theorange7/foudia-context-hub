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
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TelegramAPI is the Bot API's address.
const TelegramAPI = "https://api.telegram.org"

var tokenPattern = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{30,64}$`)

// CheckTelegramToken reports whether a token has the shape of a bot token.
func CheckTelegramToken(token string) error {
	if !tokenPattern.MatchString(token) {
		return errors.New("that is not a Telegram bot token, which looks like 123456789:letters-and-digits")
	}
	return nil
}

// CheckTelegramAPI reports whether an address may receive the bot token.
func CheckTelegramAPI(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && safeScheme(u) {
		return nil
	}
	return errors.New("the Telegram API address must be https, or http on this computer")
}

// safeScheme reports whether a secret sent to u stays private on the way.
func safeScheme(u *url.URL) bool {
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
}

// Telegram sends messages to one chat through a bot.
type Telegram struct {
	Token  string
	ChatID int64
	// API overrides TelegramAPI.
	API string
	// HTTP overrides the client.
	HTTP *http.Client
}

// SendError is a message that did not arrive.
type SendError struct {
	// RetryAfter is how long the service asks to be left alone.
	RetryAfter time.Duration
	// Permanent means that sending again cannot help.
	Permanent bool
	text      string
}

func (e *SendError) Error() string { return e.text }

// sendHTTP follows no redirect, so a secret goes only where the owner said.
var sendHTTP = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// call runs one Bot API method. The token is part of the address, and Go
// puts the address in its errors, so no error leaves here unscrubbed.
func (t *Telegram) call(ctx context.Context, method string, in, out any) error {
	scrub := func(s string) string { return strings.ReplaceAll(s, t.Token, "<bot token>") }
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	api, hc := t.API, t.HTTP
	if api == "" {
		api = TelegramAPI
	}
	if hc == nil {
		hc = sendHTTP
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(api, "/")+"/bot"+t.Token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return &SendError{Permanent: true, text: "telegram: the address does not parse"}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &SendError{text: "telegram: " + scrub(err.Error())}
	}
	defer func() { _ = resp.Body.Close() }()
	var reply struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(data, &reply)
	}
	switch {
	case err != nil:
		return &SendError{text: fmt.Sprintf("telegram: status %d with an answer that does not parse", resp.StatusCode)}
	case !reply.OK:
		return &SendError{
			RetryAfter: time.Duration(reply.Parameters.RetryAfter) * time.Second,
			Permanent:  resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests,
			text:       "telegram: " + scrub(clean(reply.Description)) + " (" + strconv.Itoa(resp.StatusCode) + ")",
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(reply.Result, out); err != nil {
		return &SendError{text: "telegram: the answer does not parse"}
	}
	return nil
}

// Send delivers one plain text message.
func (t *Telegram) Send(ctx context.Context, m Message) error {
	text := m.Text
	if r := []rune(text); len(r) > 4000 {
		text = string(r[:4000])
	}
	return t.call(ctx, "sendMessage", map[string]any{
		"chat_id": t.ChatID, "text": text, "link_preview_options": map[string]bool{"is_disabled": true},
	}, nil)
}

// Chat is a chat that has written to the bot.
type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// Chats lists the chats that wrote to the bot in the last day or so. Anyone
// can write to a bot, so the owner has to say which one is theirs.
func (t *Telegram) Chats(ctx context.Context) ([]Chat, error) {
	var updates []struct {
		Message *struct {
			Chat struct {
				ID        int64  `json:"id"`
				Type      string `json:"type"`
				Title     string `json:"title"`
				Username  string `json:"username"`
				FirstName string `json:"first_name"`
			} `json:"chat"`
		} `json:"message"`
	}
	if err := t.call(ctx, "getUpdates", map[string]any{"limit": 100, "timeout": 0}, &updates); err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	out := []Chat{}
	for _, u := range updates {
		if u.Message == nil || seen[u.Message.Chat.ID] {
			continue
		}
		c := u.Message.Chat
		seen[c.ID] = true
		name := c.Title
		if name == "" {
			name = c.FirstName
		}
		if c.Username != "" {
			name += " @" + c.Username
		}
		out = append(out, Chat{ID: c.ID, Type: c.Type, Name: clean(name)})
	}
	return out, nil
}
