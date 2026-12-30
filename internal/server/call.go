package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/session"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// errNotFound is the one answer for a path that is missing and for one the
// caller may not read, so a denial reveals nothing.
var errNotFound = errors.New("not found: nothing at that space or path, or no access to it")

const checkInReminder = "Reminder: call check_in first, then pass its session handle to every call."

// call is one tool call on its way through the hub. It collects what the
// audit record and the log line need.
type call struct {
	h      *Hub
	tool   string
	path   string
	caller identity.Caller
	start  time.Time

	space    string
	file     string
	session  string
	outcome  string
	baseFP   string
	newFP    string
	recorded bool
}

// addTool registers a tool. Every call is observed, audited and logged
// here, so a tool cannot skip any of the three.
func addTool[In, Out any](h *Hub, srv *mcp.Server, endpoint string, tool *mcp.Tool, fn func(context.Context, *call, In) (Out, error)) {
	mcp.AddTool(srv, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		var zero Out
		caller, address, ok := callerOf(req)
		if !ok {
			return nil, zero, errors.New("unauthenticated")
		}
		c := &call{h: h, tool: tool.Name, path: endpoint, caller: caller, start: h.opts.Now()}
		h.opts.Identity.Observe(ctx, caller, address, caller.App)

		out, err := fn(ctx, c, in)
		if c.outcome == "" {
			c.outcome = "ok"
			if err != nil {
				c.outcome = "error"
			}
		}
		if !c.recorded {
			// An accepted write was recorded by the notebook, between its
			// content copy and its file. Everything else is recorded here,
			// on the space's chain when the space exists and on the
			// instance chain otherwise.
			chain, container := h.instance, "instance"
			if sp, found := h.Space(c.space); found {
				chain, container = sp.Chain(), c.space
			}
			if _, aerr := chain.Append(context.WithoutCancel(ctx), audit.Record{
				Time:       c.start.UTC(),
				Credential: caller.CredentialID,
				Alias:      caller.Alias,
				Device:     caller.Device,
				App:        caller.App,
				Session:    c.session,
				Tool:       c.tool,
				Path:       c.file,
				BaseFP:     c.baseFP,
				NewFP:      c.newFP,
				Outcome:    c.outcome,
			}); aerr != nil {
				h.StorageFailed(ctx, container, aerr)
				if err == nil {
					// An unrecorded call must not succeed.
					err, c.outcome = errors.New("storage failure: the call was not recorded, try again"), "error"
				}
			}
		}
		h.noteDenial(ctx, c)
		id, protocol := newRequestID(), ""
		if t, ok := req.Extra.TokenInfo.Extra[extraTrace].(*trace); ok {
			t.set(func(t *trace) { t.calls++ })
			id, protocol = t.id, t.protocol
		}
		h.opts.Logger.LogAttrs(ctx, slog.LevelInfo, "request",
			slog.String("request_id", id),
			slog.String("alias", caller.Alias),
			slog.String("device", caller.Device),
			slog.String("app", caller.App),
			slog.String("endpoint", endpoint),
			slog.String("tool", c.tool),
			slog.String("space", c.space),
			slog.String("outcome", c.outcome),
			slog.Int64("latency_ms", h.opts.Now().Sub(c.start).Milliseconds()),
			slog.String("protocol", protocol),
		)
		if err != nil {
			return nil, zero, err
		}
		return nil, out, nil
	})
}

func callerOf(req *mcp.CallToolRequest) (identity.Caller, string, bool) {
	if req == nil || req.Extra == nil || req.Extra.TokenInfo == nil {
		return identity.Caller{}, "", false
	}
	caller, ok := req.Extra.TokenInfo.Extra[extraCaller].(identity.Caller)
	address, _ := req.Extra.TokenInfo.Extra[extraAddress].(string)
	return caller, address, ok
}

// refuse sets the outcome and returns the error the caller sees.
func (c *call) refuse(outcome, format string, args ...any) error {
	c.outcome = outcome
	return fmt.Errorf(format, args...)
}

// open checks the caller's access to a path in a space and returns the space.
// A denied path answers the same as a missing one.
func (c *call) open(ctx context.Context, slug, path string, need identity.Access) (*notebook.Space, error) {
	if !notebook.SlugPattern.MatchString(slug) {
		c.outcome = "not_found"
		return nil, errNotFound
	}
	c.space, c.file = slug, path
	if err := c.h.opts.Identity.Authorise(ctx, c.caller, slug, path, need); err != nil {
		c.outcome = "denied_scope"
		return nil, errNotFound
	}
	sp, ok := c.h.Space(slug)
	if !ok {
		c.outcome = "not_found"
		return nil, errNotFound
	}
	if need == identity.Write && c.h.paused.Load() {
		return nil, c.refuse("paused", "the hub is paused and accepts no writes for now. Reads still work")
	}
	return sp, nil
}

func (c *call) canRead(ctx context.Context, slug, path string) bool {
	return c.h.opts.Identity.Authorise(ctx, c.caller, slug, path, identity.Read) == nil
}

var registryLine = regexp.MustCompile("^- `([a-z0-9-]+)` \\(")

// view returns a document as the caller may see it. The registry holds a
// line for every project, so a line shows only to a caller who can read that
// project. The notebook writes each project on one line that starts with its
// slug, and a line of any other form is left out.
func (c *call) view(ctx context.Context, doc notebook.Doc) notebook.Doc {
	if doc.Path != notebook.RegistryPath {
		return doc
	}
	var b strings.Builder
	for line := range strings.Lines(doc.Text) {
		m := registryLine.FindStringSubmatch(line)
		if line == "\n" || line == "# Projects\n" || m != nil && c.canRead(ctx, c.space, projectPath(m[1])) {
			b.WriteString(line)
		}
	}
	if b.Len() == len(doc.Text) {
		return doc
	}
	// The last change may have been to a project that is left out, so who
	// made it and when go too. The fingerprint is that of the text served.
	text := b.String()
	fp := notebook.Fingerprint(text)
	return notebook.Doc{Path: doc.Path, Text: text, Fingerprint: fp, Stamp: notebook.Stamp{Kind: doc.Stamp.Kind, Fingerprint: fp}}
}

// requireSession returns the live session a write needs.
func (c *call) requireSession(ctx context.Context, handle string) (session.Session, error) {
	s, ok := c.h.sessions.Touch(ctx, handle, c.caller.CredentialID, "", "")
	if !ok {
		return session.Session{}, c.refuse("no_session", "no live session: call check_in first and pass the session handle it returns")
	}
	c.session, c.space = s.Handle, s.Space
	return s, nil
}

// noteRead records a read on the session when a live handle is given, and
// returns the reminder for a read without one.
func (c *call) noteRead(ctx context.Context, handle, path string) string {
	if handle != "" {
		if s, ok := c.h.sessions.Touch(ctx, handle, c.caller.CredentialID, "", ""); ok {
			c.session = s.Handle
			// A session shows to whoever can read its space, so it lists
			// no file of another space.
			if path != "" && s.Space == c.space {
				c.h.sessions.Touch(ctx, handle, c.caller.CredentialID, path, "")
			}
			return ""
		}
	}
	return checkInReminder
}

func (c *call) op(writeID string) notebook.Op {
	return notebook.Op{
		WriteID: writeID,
		Actor:   notebook.Actor{CredentialID: c.caller.CredentialID, Alias: c.caller.Alias, Device: c.caller.Device, App: c.caller.App},
		Session: c.session,
		Tool:    c.tool,
		Curator: c.caller.Curator,
	}
}

// notesLimit bounds what the hub notes about a write once it has landed.
const notesLimit = 10 * time.Second

// afterWrite returns a context for those notes. The write stands, so a caller
// that has gone away must not stop them.
func afterWrite(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), notesLimit)
}

// accepted finishes an accepted write: it marks the call as recorded,
// notes the file on the session and flags vendor or model names.
func (c *call) accepted(ctx context.Context, res notebook.Result, text string) WriteOutput {
	ctx, cancel := afterWrite(ctx)
	defer cancel()
	c.recorded, c.file, c.newFP = true, res.Path, res.Fingerprint
	if res.Duplicate {
		c.outcome = "duplicate"
		// A duplicate writes nothing, so the notebook recorded nothing.
		c.recorded = false
	} else {
		c.h.flag(ctx, c, text)
	}
	c.h.sessions.Touch(ctx, c.session, c.caller.CredentialID, "", res.Path)
	return WriteOutput{Path: res.Path, Fingerprint: res.Fingerprint, Duplicate: res.Duplicate}
}

// failed maps a notebook error to an outcome and the error the caller sees.
func (c *call) failed(ctx context.Context, err error) error {
	var stale *notebook.StaleError
	switch {
	case errors.As(err, &stale):
		c.baseFP = stale.Current.Fingerprint
		return c.refuse("stale", "stale edit: the page changed since the fingerprint you named. Base your edit on the current text and pass current_fingerprint as base_fingerprint.\ncurrent_fingerprint: %s\ncurrent_text:\n%s", stale.Current.Fingerprint, stale.Current.Text)
	case errors.Is(err, notebook.ErrRule):
		return c.refuse("rule", "refused by the document's write rule: an entry is never edited, a curated page is edited by the curator only, and the registry is maintained by the hub. Propose a change with add_entry.")
	case errors.Is(err, notebook.ErrArchived):
		return c.refuse("archived", "the project is archived and accepts no writes")
	case errors.Is(err, notebook.ErrExists):
		return c.refuse("exists", "already exists")
	case errors.Is(err, notebook.ErrLimit):
		return c.refuse("over_limit", "%s", strings.TrimPrefix(err.Error(), notebook.ErrLimit.Error()+": "))
	case errors.Is(err, storage.ErrCursor):
		return c.refuse("invalid", "that cursor did not come from this listing. Leave cursor out to start again")
	case errors.Is(err, notebook.ErrNotFound), errors.Is(err, notebook.ErrBadPath):
		c.outcome = "not_found"
		return errNotFound
	case errors.Is(err, notebook.ErrInvalid):
		return c.refuse("invalid", "%s", strings.TrimPrefix(err.Error(), notebook.ErrInvalid.Error()+": "))
	}
	c.h.StorageFailed(ctx, c.space, err)
	return c.refuse("error", "storage failure: try again")
}

// flag raises an alert when a write names a known vendor or model. The
// write itself goes through.
func (h *Hub) flag(ctx context.Context, c *call, text string) {
	lower := strings.ToLower(text)
	for _, word := range h.opts.FlagWords {
		if word != "" && strings.Contains(lower, strings.ToLower(word)) {
			h.opts.Alerts.Notify(ctx, alert.Alert{
				Kind:   alert.NameFlagged,
				Time:   h.opts.Now().UTC(),
				Detail: map[string]string{"alias": c.caller.Alias, "space": c.space, "path": c.file, "word": word},
			})
			return
		}
	}
}

// parseSince reads a date or a timestamp.
func parseSince(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("since must be a date such as 2026-01-31 or a timestamp such as 2026-01-31T09:00:00Z")
}

// archived reports whether a path belongs to an archived project, in trash
// or not.
func archived(ctx context.Context, sp *notebook.Space, path string, cache map[string]bool) bool {
	slug := notebook.ProjectOf(notebook.Origin(path))
	if slug == "" {
		return false
	}
	if v, ok := cache[slug]; ok {
		return v
	}
	p, err := sp.Project(ctx, slug)
	v := err == nil && p.State == notebook.Archived
	cache[slug] = v
	return v
}
