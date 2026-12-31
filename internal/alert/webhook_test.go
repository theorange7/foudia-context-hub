package alert

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const hookKey = "made-up-webhook-key"

func TestWebhookPostsTheAlert(t *testing.T) {
	var got map[string]any
	var auth, method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, method = r.Header.Get("Authorization"), r.Method
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	q := NewQueue(QueueOptions{Instance: "demo", Sender: &Webhook{URL: srv.URL, Key: hookKey}, Gap: time.Millisecond})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go q.Run(ctx)
	q.Notify(ctx, bad("refresh_reused", "scribe"))
	flush(q)
	if auth != "Bearer "+hookKey || method != http.MethodPost {
		t.Errorf("%s with %q", method, auth)
	}
	text, _ := got["message"].(string)
	if got["service"] != "context-hub" || got["severity"] != "critical" || got["alert"] != "bad_credential" || got["test"] != false || !strings.Contains(text, "alias: scribe") {
		t.Errorf("sent %v", got)
	}
	// A test of a grave alert must not look like one.
	if err := q.Test(ctx, ChainBreak); err != nil {
		t.Fatal(err)
	}
	if text, _ = got["message"].(string); got["severity"] != "info" || got["test"] != true || !strings.HasPrefix(text, "TEST") {
		t.Errorf("the test sent %v", got)
	}
}

func TestWebhookFailures(t *testing.T) {
	for _, tt := range []struct {
		status    int
		after     string
		permanent bool
		wait      time.Duration
	}{
		{429, "7", false, 7 * time.Second}, {503, "", false, 0}, {500, "soon", false, 0}, {408, "", false, 0},
		{401, "", true, 0}, {403, "", true, 0}, {404, "", true, 0}, {302, "", true, 0},
	} {
		followed := false
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", tt.after)
			w.Header().Set("Location", other.URL)
			w.WriteHeader(tt.status)
			_, _ = io.WriteString(w, "you sent "+r.Header.Get("Authorization"))
		}))
		err := (&Webhook{URL: srv.URL + "/private-part", Key: hookKey}).Send(context.Background(), Message{Text: "x"})
		var se *SendError
		if !errors.As(err, &se) || se.Permanent != tt.permanent || se.RetryAfter != tt.wait {
			t.Errorf("%d: %#v", tt.status, err)
		} else if strings.Contains(err.Error(), hookKey) || strings.Contains(err.Error(), "private-part") {
			t.Errorf("%d: the error gives away a secret: %v", tt.status, err)
		}
		if followed {
			t.Errorf("%d: the key followed a redirect", tt.status)
		}
		srv.Close()
		other.Close()
	}
	err := (&Webhook{URL: "http://127.0.0.1:1/private-part", Key: hookKey}).Send(context.Background(), Message{})
	var se *SendError
	if !errors.As(err, &se) || se.Permanent || strings.Contains(err.Error(), "private-part") {
		t.Errorf("no server: %v", err)
	}
}

func TestWebhookChecks(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://hooks.example.com/a?b=c": true, "http://127.0.0.1:99/x": true, "http://hooks.example.com": false,
		"https://u:p@hooks.example.com": false, "https://hooks.example.com/#a": false, "hooks.example.com": false, "": false,
	} {
		if err := CheckWebhookURL(raw); (err == nil) != ok {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for key, ok := range map[string]bool{hookKey: true, "short": false, "Bearer made-up-key": false, "made-up\r\nX: y": false, "": false} {
		if err := CheckWebhookKey(key); (err == nil) != ok {
			t.Errorf("%q: %v", key, err)
		}
	}
}

func TestSeverity(t *testing.T) {
	critical := map[string]bool{
		"chain_break": true, "lease_conflict": true, "curator_signin": true, "bad_credential refresh_reused": true,
		"storage_failure not_started": true, "storage_failure repeated": true,
	}
	for _, k := range AllKinds {
		for _, reason := range []string{"", "revoked", "wrong_endpoint", "refresh_reused", ReasonNotStarted, ReasonRepeated} {
			want := Info
			if critical[string(k)] || critical[string(k)+" "+reason] {
				want = Critical
			}
			if got := NewMessage("demo", Alert{Kind: k, Detail: map[string]string{"reason": reason}}).Severity; got != want {
				t.Errorf("%s %q is %s, want %s", k, reason, got, want)
			}
		}
	}
}
