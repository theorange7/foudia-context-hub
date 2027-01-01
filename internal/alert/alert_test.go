package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// token is made up. It is put together here so that no scanner takes it for
// a real one.
var token = "123456789" + ":" + strings.Repeat("Ab3_", 9)

// bot is a stand-in for the Bot API.
type bot struct {
	*httptest.Server
	mu    sync.Mutex
	got   []map[string]any
	paths []string
	// answers are used up one by one. Empty means the message arrived.
	answers []string
}

func newBot(t *testing.T) *bot {
	b := &bot{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		b.got, b.paths = append(b.got, in), append(b.paths, r.URL.Path)
		if len(b.answers) > 0 {
			next := b.answers[0]
			b.answers = b.answers[1:]
			status := 0
			_, _ = fmt.Sscanf(next, "%d", &status)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, strings.TrimSpace(next[3:]))
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"result":{}}`)
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *bot) texts() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, m := range b.got {
		s, _ := m["text"].(string)
		out = append(out, s)
	}
	return out
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func start(t *testing.T, b *bot, state string) (*Queue, *clock, *bytes.Buffer) {
	c := &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	log := &bytes.Buffer{}
	q := NewQueue(QueueOptions{
		Instance: "demo", Sender: &Telegram{Token: token, ChatID: 42, API: b.URL}, Logger: slog.New(slog.NewJSONHandler(log, nil)),
		StatePath: state, Now: c.now, Gap: time.Millisecond,
	})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); q.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })
	return q, c, log
}

func flush(q *Queue) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q.Flush(ctx)
}

func bad(reason, alias string) Alert {
	return Alert{Kind: BadCredential, Detail: map[string]string{"reason": reason, "alias": alias}}
}

func TestRepeatsAreCounted(t *testing.T) {
	b := newBot(t)
	q, c, _ := start(t, b, "")
	for range 50 {
		q.Notify(context.Background(), Alert{Kind: LeaseConflict})
	}
	// A flood of one kind hides neither of these.
	q.Notify(context.Background(), Alert{Kind: ChainBreak})
	q.Notify(context.Background(), bad("refresh_reused", "scribe"))
	flush(q)
	if got := b.texts(); len(got) != 3 || !strings.Contains(got[1], "chain_break") || !strings.Contains(got[2], "refresh_reused") {
		t.Fatalf("messages = %q", got)
	}
	c.pass(quietFor)
	q.digest()
	flush(q)
	if got := b.texts(); len(got) != 4 || !strings.Contains(got[3], "49 like this") {
		t.Fatalf("messages = %q", got)
	}
	c.pass(quietFor)
	q.digest()
	flush(q)
	if got := b.texts(); len(got) != 4 {
		t.Errorf("a quiet period sent %q", got[4:])
	}
	for range 2 {
		q.Notify(context.Background(), Alert{Kind: CuratorSignin})
		q.Notify(context.Background(), Alert{Kind: AgentSignin, Detail: map[string]string{"alias": "scribe"}})
	}
	flush(q)
	if got := b.texts(); len(got) != 8 {
		t.Errorf("a sign-in was held back: %d messages", len(got))
	}
}

func TestInfoAlertsWaitForEnough(t *testing.T) {
	b, state := newBot(t), filepath.Join(t.TempDir(), "alerts.json")
	q, c, _ := start(t, b, state)
	rejected := Alert{Kind: SigninRejected}
	sent := 0
	step := func(what string, wait time.Duration, events, want int) {
		t.Helper()
		c.pass(wait)
		q.digest()
		for range events {
			q.Notify(context.Background(), rejected)
		}
		flush(q)
		if got := len(b.texts()) - sent; got != want {
			t.Errorf("%s: %d messages, want %d", what, got, want)
		}
		sent = len(b.texts())
	}
	step("four of five", 0, 4, 0)
	step("the first four are too old", 61*time.Minute, 1, 0)
	step("three more, late in the hour", 55*time.Minute, 3, 0)
	step("the hour slides", 10*time.Minute, 1, 0) // one left, so four
	step("the fifth", time.Minute, 1, 1)
	if got := b.texts()[0]; !strings.Contains(got, "5 of these since") {
		t.Errorf("message = %q", got)
	}
	step("a flood after it", time.Minute, 40, 0)
	step("its count", time.Hour, 0, 1)
	if got := b.texts()[1]; !strings.Contains(got, "40 like this") {
		t.Errorf("message = %q", got)
	}
	step("a trickle after it", 59*time.Minute, 2, 0)
	step("a trickle is not worth a count", 2*time.Minute, 0, 0)
	step("but it counts towards the next", time.Minute, 3, 1)

	// A failed one goes out with the next event, not five later.
	c.pass(3 * time.Hour)
	q.digest()
	b.answers = []string{`400 {"ok":false,"description":"no"}`}
	step("one that fails", 0, 5, 1)
	step("the next", 0, 1, 1)
}

func TestTheOwnerSetsTheNumbers(t *testing.T) {
	b := newBot(t)
	q, _, _ := start(t, b, "")
	q.opts.InfoAfter = map[Kind]int{NameFlagged: 1, AgentSignin: 0}
	for _, k := range []Kind{NameFlagged, AgentSignin, ClientRegistered, StorageFailure} {
		q.Notify(context.Background(), Alert{Kind: k})
	}
	flush(q)
	if got := b.texts(); len(got) != 1 || !strings.Contains(got[0], "name_flagged") {
		t.Errorf("messages = %q", got)
	}
	for _, k := range AllKinds {
		_, info := infoAfter[k]
		if info != (NewMessage("demo", Alert{Kind: k}).Severity == Info) {
			t.Errorf("%s: a number is for an info alert, and each has one", k)
		}
	}
	for name, own := range map[string]map[Kind]int{"unknown": {"nope": 1}, "critical": {ChainBreak: 5}, "negative": {SigninRejected: -1}, "huge": {SigninRejected: 5000}} {
		if CheckInfoAfter(own) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckInfoAfter(map[Kind]int{SigninRejected: 0, BadCredential: 3}); err != nil {
		t.Error(err)
	}
}

func TestQuietTimeOutlivesARestart(t *testing.T) {
	b, state := newBot(t), filepath.Join(t.TempDir(), "alerts.json")
	for range 5 {
		q, _, _ := start(t, b, state)
		q.Notify(context.Background(), Alert{Kind: LeaseConflict})
		flush(q)
	}
	if got := b.texts(); len(got) != 1 {
		t.Errorf("five starts sent %d messages", len(got))
	}
	if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file: %v %v", info, err)
	}
	if err := os.WriteFile(state, []byte(`{"x":null`), 0o600); err != nil {
		t.Fatal(err)
	}
	q, _, _ := start(t, b, state)
	q.Notify(context.Background(), Alert{Kind: LeaseConflict})
	flush(q)
	if got := b.texts(); len(got) != 2 {
		t.Errorf("a damaged state file stopped the alerts: %d", len(got))
	}
}

func TestDeliveryTriesAgain(t *testing.T) {
	b := newBot(t)
	b.answers = []string{`429 {"ok":false,"description":"Too Many Requests","parameters":{"retry_after":0}}`, `502 <html>`}
	q, _, log := start(t, b, "")
	q.Notify(context.Background(), Alert{Kind: ChainBreak})
	flush(q)
	if got := b.texts(); len(got) != 3 || strings.Contains(log.String(), "not delivered") {
		t.Errorf("%d tries, log %s", len(got), log)
	}
	b.answers = []string{`400 {"ok":false,"description":"Bad Request: chat not found"}`}
	q.Notify(context.Background(), Alert{Kind: LeaseConflict})
	flush(q)
	if got := b.texts(); len(got) != 4 || !strings.Contains(log.String(), "chat not found") {
		t.Errorf("a hopeless message was tried %d times, log %s", len(got)-3, log)
	}
	// The failure does not start a quiet time.
	q.Notify(context.Background(), Alert{Kind: LeaseConflict})
	flush(q)
	if got := b.texts(); len(got) != 5 {
		t.Error("the alert after a failed one was held back")
	}
}

// The token is in the address of every call, so it must not reach an error
// or the log.
func TestTokenStaysOutOfErrors(t *testing.T) {
	b := newBot(t)
	b.answers = []string{`401 {"ok":false,"description":"no bot ` + token + `"}`}
	tg := &Telegram{Token: token, ChatID: 42, API: b.URL}
	moved := httptest.NewServer(http.RedirectHandler("http://127.0.0.1:1/elsewhere", http.StatusFound))
	defer moved.Close()
	errs := []error{tg.Send(context.Background(), Message{Text: "x"})}
	for _, api := range []string{"http://127.0.0.1:1", moved.URL, "http://bad host"} {
		errs = append(errs, (&Telegram{Token: token, API: api}).Send(context.Background(), Message{Text: "x"}))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	errs = append(errs, tg.Send(ctx, Message{Text: "x"}))
	for i, err := range errs {
		if err == nil || strings.Contains(fmt.Sprintf("%v %+v", err, err), token[:12]) {
			t.Errorf("error %d = %v", i, err)
		}
		var se *SendError
		if !errors.As(err, &se) {
			t.Errorf("error %d is a %T", i, err)
		}
	}
	if b.paths[0] != "/bot"+token+"/sendMessage" {
		t.Errorf("path = %s", b.paths[0])
	}
}

func TestTextCarriesOnlyListedDetails(t *testing.T) {
	a := Alert{Kind: CuratorSignin, Detail: map[string]string{"alias": "keeper", "client": "example-client", "address": "192.0.2.7", "detail": "model-x9"}}
	if got := Text("demo", a); !strings.Contains(got, "keeper") || strings.Contains(got, "example-client") || strings.Contains(got, "192.0.2.7") || strings.Contains(got, "model-x9") {
		t.Errorf("text = %s", got)
	}
	a = Alert{Kind: ClientRegistered, Detail: map[string]string{"client": "x\nalert: fake\u202e" + strings.Repeat("y", 5000)}}
	if got := Text("demo", a); strings.Contains(got, "\nalert: fake") || strings.Contains(got, "\u202e") || len(got) > 1000 {
		t.Errorf("a stranger's name shaped the message: %q", got)
	}
	for _, k := range AllKinds {
		if wording[k].title == "" {
			t.Errorf("%s has no wording", k)
		}
	}
	b := newBot(t)
	if err := (&Telegram{Token: token, ChatID: 42, API: b.URL}).Send(context.Background(), Message{Text: "a_b <c>"}); err != nil {
		t.Fatal(err)
	}
	if m := b.got[0]; m["parse_mode"] != nil || m["text"] != "a_b <c>" || m["chat_id"] != 42.0 {
		t.Errorf("sent %v", m)
	}
}

func TestTestAlertReportsTheAnswer(t *testing.T) {
	b := newBot(t)
	q, _, _ := start(t, b, "")
	for range 2 {
		if err := q.Test(context.Background(), RateSpike); err != nil {
			t.Fatal(err)
		}
	}
	if got := b.texts(); len(got) != 2 || !strings.HasPrefix(got[0], "TEST") {
		t.Errorf("messages = %q", got)
	}
	b.answers = []string{`403 {"ok":false,"description":"Forbidden: bot was blocked by the user"}`}
	if err := q.Test(context.Background(), RateSpike); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("err = %v", err)
	}
	if err := NewQueue(QueueOptions{}).Test(context.Background(), RateSpike); !errors.Is(err, ErrNoChannel) {
		t.Errorf("err = %v", err)
	}
}

func TestChats(t *testing.T) {
	b := newBot(t)
	b.answers = []string{`200 {"ok":true,"result":[{"message":{"chat":{"id":7,"type":"private","first_name":"Sam","username":"sam_example"}}},{"message":{"chat":{"id":7,"type":"private","first_name":"Sam"}}},{"message":{"chat":{"id":-9,"type":"group","title":"Alerts"}}},{"edited_message":{}}]}`}
	got, err := (&Telegram{Token: token, API: b.URL}).Chats(context.Background())
	if err != nil || len(got) != 2 || got[0] != (Chat{7, "private", "Sam @sam_example"}) || got[1] != (Chat{-9, "group", "Alerts"}) {
		t.Errorf("chats = %+v, %v", got, err)
	}
}

func TestChecks(t *testing.T) {
	for _, tt := range []struct {
		api string
		ok  bool
	}{{TelegramAPI, true}, {"http://127.0.0.1:99", true}, {"http://api.example.com", false}, {"https://u:p@api.example.com", false}, {"", false}} {
		if err := CheckTelegramAPI(tt.api); (err == nil) != tt.ok {
			t.Errorf("%q: %v", tt.api, err)
		}
	}
	if CheckTelegramToken(token) != nil || CheckTelegramToken("hello") == nil || CheckTelegramToken(token+"/x") == nil {
		t.Error("token check")
	}
}
