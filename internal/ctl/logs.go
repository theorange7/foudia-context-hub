package ctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/theorange7/foudia-context-hub/internal/plan"
)

const (
	// aroundIt is how much --at shows on each side of a time.
	aroundIt = 5 * time.Minute
	// logPage is how many lines one query to Cloudflare asks for, and
	// logPages how many queries one command makes.
	logPage  = 1000
	logPages = 10
)

// logLine is one line of the hub's log.
type logLine struct {
	time time.Time
	raw  json.RawMessage
	// These are the fields that the table and the filters read.
	Msg, Kind, Alias, Device, App, Endpoint, Method, Tool, Space, Outcome, Reason, Address, Error string
	Status                                                                                        int
	Detail                                                                                        json.RawMessage
}

// parseLine reads one line. A line that is no JSON object, such as a crash
// report, is kept as text.
func parseLine(raw []byte, at time.Time) logLine {
	var fields map[string]json.RawMessage
	l := logLine{time: at}
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		l.Msg = string(raw)
		l.raw, _ = json.Marshal(map[string]any{"time": at, "msg": l.Msg})
		return l
	}
	delete(fields, "$cf") // Cloudflare's own, and the same on every line
	// A field of another type is left out of the table and stays in the JSON.
	str := func(name string) (s string) { _ = json.Unmarshal(fields[name], &s); return s }
	for name, to := range map[string]*string{
		"msg": &l.Msg, "kind": &l.Kind, "alias": &l.Alias, "device": &l.Device, "app": &l.App, "endpoint": &l.Endpoint, "method": &l.Method,
		"tool": &l.Tool, "space": &l.Space, "outcome": &l.Outcome, "reason": &l.Reason, "address": &l.Address, "error": &l.Error,
	} {
		*to = str(name)
	}
	if l.Msg == "" {
		l.Msg = str("message") // Cloudflare's own lines, such as a start or a stop
	}
	_ = json.Unmarshal(fields["status"], &l.Status)
	if t, err := time.Parse(time.RFC3339, str("time")); err == nil {
		l.time = t
	}
	var detail map[string]string
	if json.Unmarshal(fields["detail"], &detail) == nil {
		if l.Alias == "" {
			l.Alias = detail["alias"]
		}
		if l.Address == "" {
			l.Address = detail["address"]
		}
		if l.Reason == "" {
			l.Reason = detail["reason"]
		}
		if l.Endpoint == "" {
			l.Endpoint = detail["endpoint"]
		}
	}
	l.raw, _ = json.Marshal(fields)
	return l
}

// turnedAway reports whether the hub refused what the line is about.
func (l logLine) turnedAway() bool {
	switch l.Outcome {
	case "unauthenticated", "forbidden", "rate_limited", "refused", "ended":
		return true
	}
	return strings.HasPrefix(l.Outcome, "denied_") || l.Msg == "request_refused" || l.Msg == "signin_rate_limited"
}

func (l logLine) row() []string {
	what := l.Msg
	switch {
	case l.Kind != "":
		what += " " + l.Kind
	case l.Tool != "":
		what = l.Tool
	case l.Method != "":
		what = l.Method
	}
	result := l.Outcome
	if l.Reason != "" {
		result = strings.TrimSpace(result + " " + l.Reason)
	}
	where := l.Endpoint
	if l.Space != "" {
		where = l.Space
	}
	if l.Error != "" {
		where = strings.TrimSpace(where + " " + l.Error)
	}
	row := []string{l.time.Local().Format("01-02 15:04:05"), what, l.Alias, l.App, result, where, l.Address}
	for i, s := range row {
		row[i] = dash(oneLine(s))
	}
	return row
}

// oneLine makes a value safe to print. Some come from strangers.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	return strings.TrimSpace(clip(s, 120))
}

// logs shows the hub's own log. It changes nothing.
func (r *run) logs() func(context.Context) error {
	hosted := r.fs.String("cloudflare", "", "for a hub hosted on Cloudflare: the repo's deploy/cloudflare directory, which reaches it through your Cloudflare sign-in")
	file := r.fs.String("file", "", "the log to read, or - for standard input. Empty reads the log of a hub that hubctl install set up on a Mac")
	since := r.fs.Duration("since", time.Hour, "how far back to look, such as 30m or 24h")
	at := r.fs.String("at", "", "look 5 minutes each side of a time instead, such as 22:51, \"2026-01-02 22:51\" or an alert's own time")
	alerts := r.fs.Bool("alerts", false, "show only what raised an alert")
	refusedOnly := r.fs.Bool("refused", false, "show only what the hub turned away")
	agent := r.fs.String("agent", "", "show only one agent's lines")
	return func(ctx context.Context) error {
		if *hosted != "" && *file != "" {
			return usage("give either --cloudflare or --file")
		}
		to := time.Now()
		from := to.Add(-*since)
		if *since <= 0 {
			return usage("--since must be more than 0")
		}
		if *at != "" {
			t, err := parseAt(*at, to)
			if err != nil {
				return err
			}
			from, to = t.Add(-aroundIt), t.Add(aroundIt)
		}
		var read func() ([]logLine, bool, error)
		source := *file
		switch {
		case *hosted != "":
			h, err := r.hosted(*hosted)
			if err != nil {
				return err
			}
			source = "Cloudflare's logs of " + h.address
			read = func() ([]logLine, bool, error) { return h.logs(ctx, from, to) }
		case *file == "":
			t, err := r.target("", "")
			if err != nil {
				return err
			}
			if t.OS != "darwin" {
				return refused("systemd keeps this hub's log. Run: journalctl --user -u %s -o cat | hubctl logs --file -", filepath.Base(t.UnitPath()))
			}
			source = filepath.Join(t.Root, "hub.log")
			fallthrough
		default:
			read = func() ([]logLine, bool, error) { return r.logFile(source, from, to) }
		}
		if r.dryRun {
			p := plan.New("logs")
			p.Add("read", source, "changes nothing")
			return r.showPlan(p)
		}
		lines, more, err := read()
		if err != nil {
			return err
		}
		lines = slices.DeleteFunc(lines, func(l logLine) bool {
			return l.time.Before(from) || l.time.After(to) || *alerts && l.Msg != "alert" || *refusedOnly && !l.turnedAway() || *agent != "" && l.Alias != *agent
		})
		slices.SortStableFunc(lines, func(a, b logLine) int { return a.time.Compare(b.time) })
		if more {
			fmt.Fprintln(r.Stderr, "there are more lines than one command reads, so the oldest are missing. Ask for a shorter time")
		}
		raw := []json.RawMessage{}
		for _, l := range lines {
			raw = append(raw, l.raw)
		}
		return r.out(raw, func(w io.Writer) {
			if len(lines) == 0 {
				fmt.Fprintf(w, "nothing between %s and %s\n", when(from), when(to))
				return
			}
			rows := [][]string{{"TIME", "WHAT", "AGENT", "APP", "RESULT", "WHERE", "ADDRESS"}}
			for _, l := range lines {
				rows = append(rows, l.row())
			}
			table(w, rows...)
		})
	}
}

// parseAt reads a time as an owner or an alert writes it. A bare clock time
// is the latest one that has passed.
func parseAt(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, s, now.Location()); err == nil {
			return t, nil
		}
	}
	for _, layout := range []string{"15:04:05", "15:04"} {
		c, err := time.Parse(layout, s)
		if err != nil {
			continue
		}
		t := time.Date(now.Year(), now.Month(), now.Day(), c.Hour(), c.Minute(), c.Second(), 0, now.Location())
		if t.After(now) {
			t = t.AddDate(0, 0, -1)
		}
		return t, nil
	}
	return time.Time{}, usage("%q is not a time. Write it as 22:51 or \"2026-01-02 22:51\"", s)
}

// logFile reads the lines of a log between two times.
func (r *run) logFile(path string, from, to time.Time) ([]logLine, bool, error) {
	in := r.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, refused("there is no log at %s. For a hosted hub, give --cloudflare", path)
		}
		if err != nil {
			return nil, false, err
		}
		defer f.Close()
		in = f
	}
	var out []logLine
	last := from // a line with no time of its own belongs to the one before
	b := bufio.NewReader(in)
	for {
		raw, err := b.ReadBytes('\n')
		if raw = bytes.TrimSpace(raw); len(raw) > 0 {
			l := parseLine(raw, last)
			last = l.time
			if !l.time.Before(from) && !l.time.After(to) {
				out = append(out, l)
			}
		}
		if err == io.EOF {
			return out, false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
}

var bareUUID = regexp.MustCompile(`^([0-9a-f]{8})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{12})$`)

// logs asks Cloudflare for what the hub's containers logged, the latest
// first. It does not wake the hub.
func (h *hostedHub) logs(ctx context.Context, from, to time.Time) (out []logLine, more bool, err error) {
	app, err := h.app(ctx)
	if err != nil {
		return nil, false, err
	}
	query := map[string]any{
		"queryId": "hubctl-logs", "view": "events", "limit": logPage,
		"timeframe": map[string]int64{"from": from.UnixMilli(), "to": to.UnixMilli()},
		"parameters": map[string]any{
			"datasets": []string{"containers"},
			"filters": []map[string]string{{
				"key": "$metadata.service", "operation": "eq", "type": "string",
				"value": bareUUID.ReplaceAllString(app, "$1-$2-$3-$4-$5"),
			}},
		},
	}
	seen := map[string]bool{} // a page can start with the end of the one before
	for range logPages {
		body, err := json.Marshal(query)
		if err != nil {
			return nil, false, err
		}
		var ans struct {
			Events struct {
				Events []struct {
					Source    json.RawMessage
					Timestamp int64
					Metadata  struct{ ID string } `json:"$metadata"`
				}
			}
		}
		if err := h.list(ctx, &ans, "o11y", "telemetry", "query", "--body", string(body)); err != nil {
			return nil, false, err
		}
		page := ans.Events.Events
		for _, e := range page {
			if seen[e.Metadata.ID] {
				continue
			}
			seen[e.Metadata.ID] = true
			raw := []byte(e.Source)
			var text string
			if json.Unmarshal(raw, &text) == nil {
				raw = []byte(text)
			}
			out = append(out, parseLine(raw, time.UnixMilli(e.Timestamp)))
		}
		if len(page) < logPage {
			return out, false, nil
		}
		query["offset"] = page[len(page)-1].Metadata.ID
	}
	return out, true, nil
}
