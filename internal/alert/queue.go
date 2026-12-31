package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Message is one alert as a channel delivers it.
type Message struct {
	Kind     Kind
	Severity Severity
	Text     string
	// Test marks a message that reports nothing.
	Test bool
}

// Sender delivers one message.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// ErrNoChannel means alerts only reach the log.
var ErrNoChannel = errors.New("no alert channel is set. Run hubctl alerts")

const (
	maxQueue = 200
	attempts = 6
)

// QueueOptions configures a Queue.
type QueueOptions struct {
	Instance string
	// Sender delivers messages. Nil leaves alerts in the log only.
	Sender Sender
	Logger *slog.Logger
	// InfoAfter overrides how many events within an hour send an info alert.
	InfoAfter map[Kind]int
	// StatePath is a file that remembers when each alert was last sent. A
	// service manager restarts a hub that cannot start, over and over, and
	// the file keeps that to one message. Empty keeps no file.
	StatePath string
	Now       func() time.Time
	// Gap is the pause between messages, and between tries.
	Gap time.Duration
}

// entry is one alert and what has happened to it lately.
type entry struct {
	// Last is when it was last sent. Zero means that it is being counted.
	Last time.Time `json:"last"`
	// Recent holds the times of the latest events, for an alert that needs
	// more than one.
	Recent []time.Time `json:"recent,omitempty"`
	Held   int         `json:"held,omitempty"`
	Latest *Alert      `json:"latest,omitempty"`
}

type message struct {
	key string
	Message
}

// note adds an event and forgets those that no longer count.
func (e *entry) note(now time.Time, r rule) {
	if r.need < 2 {
		return
	}
	e.Recent = append(e.Recent, now)
	e.forget(now, r)
	e.Recent = e.Recent[max(0, len(e.Recent)-r.need):]
}

func (e *entry) forget(now time.Time, r rule) {
	e.Recent = slices.DeleteFunc(e.Recent, func(t time.Time) bool { return now.Sub(t) > r.window })
}

// Queue logs every alert and delivers it in the background. A critical one
// goes out at once, and an info one after as many events as its rule asks
// for. Repeats are counted and sent as one message.
type Queue struct {
	opts QueueOptions
	ch   chan message

	mu      sync.Mutex
	entries map[string]*entry
	pending int
	idle    chan struct{} // closed while nothing is pending

	send sync.Mutex // one message at a time, in order
}

// NewQueue builds a queue. Run delivers what it holds.
func NewQueue(opts QueueOptions) *Queue {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Gap == 0 {
		opts.Gap = time.Second
	}
	q := &Queue{opts: opts, ch: make(chan message, maxQueue), entries: map[string]*entry{}, idle: make(chan struct{})}
	close(q.idle)
	if opts.StatePath != "" {
		data, err := os.ReadFile(opts.StatePath)
		if err == nil {
			err = json.Unmarshal(data, &q.entries)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			opts.Logger.Warn("alert state not read", "error", err.Error())
		}
		if q.entries == nil {
			q.entries = map[string]*entry{}
		}
		maps.DeleteFunc(q.entries, func(_ string, e *entry) bool { return e == nil })
	}
	return q
}

// key groups repeats. An address is no part of it, because a flood comes
// from many. The reason is, so that harmless ones cannot hide a revoked
// credential or a stolen token.
func key(a Alert) string {
	return strings.Join([]string{string(a.Kind), a.Detail["reason"], a.Detail["alias"], a.Detail["container"]}, "|")
}

// kept returns as much of an alert as its rule depends on.
func kept(key string) Alert {
	parts := append(strings.Split(key, "|"), "")
	return Alert{Kind: Kind(parts[0]), Detail: map[string]string{"reason": parts[1]}}
}

// Notify logs an alert and queues it. It never waits for the network.
func (q *Queue) Notify(ctx context.Context, a Alert) {
	q.opts.Logger.LogAttrs(ctx, slog.LevelWarn, "alert", slog.String("kind", string(a.Kind)), slog.Any("detail", a.Detail))
	if q.opts.Sender == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.rule(a)
	if r.need == 0 {
		return
	}
	now, k := q.opts.Now(), key(a)
	e := q.entries[k]
	if e == nil {
		e = &entry{}
		q.entries[k] = e
	}
	e.note(now, r)
	switch {
	case now.Sub(e.Last) < r.window && !r.always:
		e.Held++
		e.Latest = &a
	case len(e.Recent) < r.need && r.need > 1:
		// Too few so far. The log has them.
		*e = entry{Recent: e.Recent}
	default:
		m := NewMessage(q.opts.Instance, a)
		if r.need > 1 {
			m.Text += fmt.Sprintf("\n%d of these since %s. This is the latest", len(e.Recent), e.Recent[0].UTC().Format(time.RFC3339))
		} else if e.Held > 0 {
			m.Text += fmt.Sprintf("\nbefore this: %d more since %s", e.Held, e.Last.UTC().Format(time.RFC3339))
		}
		*e = entry{Last: now, Recent: e.Recent}
		q.enqueue(message{k, m})
	}
	q.save()
}

// enqueue adds a message. The caller holds q.mu.
func (q *Queue) enqueue(m message) {
	select {
	case q.ch <- m:
		if q.pending == 0 {
			q.idle = make(chan struct{})
		}
		q.pending++
	default:
		q.again(m.key)
		q.opts.Logger.Error("alert dropped, the queue is full", "alert", m.key)
	}
}

// again lets the next event of its kind have a fresh try. The caller holds
// q.mu.
func (q *Queue) again(key string) {
	if e := q.entries[key]; e != nil && len(e.Recent) > 0 {
		*e = entry{Recent: e.Recent}
		return
	}
	delete(q.entries, key)
}

// save writes the state file. The caller holds q.mu.
func (q *Queue) save() {
	if q.opts.StatePath == "" {
		return
	}
	data, err := json.Marshal(q.entries)
	if err == nil {
		err = writeFile(q.opts.StatePath, data)
	}
	if err != nil {
		q.opts.Logger.Warn("alert state not saved", "error", err.Error())
	}
}

func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".alerts-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// digest sends the count of what was held back once its quiet time is over.
// An info alert is sent again only if enough was held back.
func (q *Queue) digest() {
	q.mu.Lock()
	defer q.mu.Unlock()
	now, changed := q.opts.Now(), false
	for k, e := range q.entries {
		r := q.rule(kept(k))
		if now.Sub(e.Last) < r.window {
			continue
		}
		if e.Held == 0 || e.Latest == nil || e.Held < r.need || r.need == 0 {
			// What was held back still counts towards the next one.
			e.forget(now, r)
			if len(e.Recent) == 0 {
				delete(q.entries, k)
				changed = true
			} else if !e.Last.IsZero() {
				*e = entry{Recent: e.Recent}
				changed = true
			}
			continue
		}
		changed = true
		m := NewMessage(q.opts.Instance, *e.Latest)
		m.Text += fmt.Sprintf("\n%d like this since %s. This is the latest", e.Held, e.Last.UTC().Format(time.RFC3339))
		*e = entry{Last: now}
		q.enqueue(message{k, m})
	}
	if changed {
		q.save()
	}
}

// Run delivers messages until ctx ends.
func (q *Queue) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			q.digest()
		case m := <-q.ch:
			err := q.deliver(ctx, m.Message)
			q.mu.Lock()
			if err != nil {
				q.opts.Logger.Error("alert not delivered", "alert", m.key, "error", err.Error())
				q.again(m.key)
				q.save()
			}
			if q.pending--; q.pending == 0 {
				close(q.idle)
			}
			q.mu.Unlock()
		}
	}
}

// deliver sends one message, and tries again while that can help.
func (q *Queue) deliver(ctx context.Context, m Message) error {
	q.send.Lock()
	defer q.send.Unlock()
	var err error
	for i := range attempts {
		wait := q.opts.Gap
		if err = q.opts.Sender.Send(ctx, m); err != nil {
			var se *SendError
			if errors.As(err, &se) && se.Permanent {
				return err
			}
			wait = q.opts.Gap << i
			if se != nil && se.RetryAfter > wait {
				wait = min(se.RetryAfter, 5*time.Minute)
			}
		}
		select {
		case <-ctx.Done():
			if err == nil {
				return nil
			}
			return fmt.Errorf("%w, and the hub is stopping", err)
		case <-time.After(wait):
		}
		if err == nil {
			return nil
		}
	}
	return err
}

// Flush waits until everything queued has been tried, or ctx ends.
func (q *Queue) Flush(ctx context.Context) {
	q.mu.Lock()
	idle := q.idle
	q.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// Test sends one alert of a kind now, past the quiet time, and returns what
// the channel answered.
func (q *Queue) Test(ctx context.Context, k Kind) error {
	if q.opts.Sender == nil {
		return ErrNoChannel
	}
	a := Alert{Kind: k, Time: q.opts.Now(), Detail: map[string]string{"test": "true"}}
	q.opts.Logger.LogAttrs(ctx, slog.LevelInfo, "alert_test", slog.String("kind", string(k)))
	q.send.Lock()
	defer q.send.Unlock()
	m := NewMessage(q.opts.Instance, a)
	m.Test, m.Severity, m.Text = true, Info, "TEST, nothing is wrong\n"+m.Text
	err := q.opts.Sender.Send(ctx, m)
	select {
	case <-ctx.Done():
	case <-time.After(q.opts.Gap):
	}
	return err
}
