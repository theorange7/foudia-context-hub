package server

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
)

// CuratePageInput is the input of the curate_page tool.
type CuratePageInput struct {
	Session         string `json:"session" jsonschema:"the session handle from check_in"`
	WriteID         string `json:"write_id" jsonschema:"a fresh unique ID for this write, 8 characters or more"`
	Path            string `json:"path"`
	Text            string `json:"text" jsonschema:"the page's whole new text"`
	BaseFingerprint string `json:"base_fingerprint,omitempty" jsonschema:"when set, the edit lands only if the page still has this fingerprint"`
}

// MoveInput is the input of the move tool.
type MoveInput struct {
	Session string `json:"session" jsonschema:"the session handle from check_in"`
	WriteID string `json:"write_id" jsonschema:"a fresh unique ID for this write, 8 characters or more"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// GrantLeft is a grant that still names a path that moved.
type GrantLeft struct {
	Alias  string `json:"alias"`
	Path   string `json:"path"`
	Access string `json:"access"`
}

// MoveOutput is the result of a move.
type MoveOutput struct {
	Path        string      `json:"path"`
	Fingerprint string      `json:"fingerprint"`
	Duplicate   bool        `json:"duplicate,omitempty"`
	GrantsLeft  []GrantLeft `json:"grants_left,omitempty" jsonschema:"grants that still name the old path"`
}

// SetProjectStateInput is the input of the set_project_state tool.
type SetProjectStateInput struct {
	Session string `json:"session" jsonschema:"the session handle from check_in"`
	WriteID string `json:"write_id" jsonschema:"a fresh unique ID for this write, 8 characters or more"`
	Project string `json:"project"`
	State   string `json:"state" jsonschema:"active, paused or archived"`
}

// HistoryInput is the input of the history tool.
type HistoryInput struct {
	Space   string `json:"space"`
	Path    string `json:"path"`
	Session string `json:"session,omitempty"`
}

// HistoryState is one state a file has held.
type HistoryState struct {
	Fingerprint string    `json:"fingerprint,omitempty"`
	Alias       string    `json:"alias"`
	Time        time.Time `json:"time"`
	Event       string    `json:"event" jsonschema:"write or remove"`
}

// HistoryOutput is the history of one file.
type HistoryOutput struct {
	Path   string         `json:"path"`
	States []HistoryState `json:"states"`
}

// RestoreInput is the input of the restore tool.
type RestoreInput struct {
	Session     string `json:"session" jsonschema:"the session handle from check_in"`
	WriteID     string `json:"write_id" jsonschema:"a fresh unique ID for this write, 8 characters or more"`
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint" jsonschema:"the fingerprint of the earlier state, from history"`
}

func (h *Hub) addCuratorTools(srv *mcp.Server) {
	addTool(h, srv, CuratorPath, &mcp.Tool{
		Name:        "curate_page",
		Description: "Create or edit a curated page, such as a project's brief. Only the curator has this tool.",
	}, h.curatePage)
	addTool(h, srv, CuratorPath, &mcp.Tool{
		Name:        "move",
		Description: "Move or rename a file. Reports any grant that still names the old path.",
	}, h.move)
	addTool(h, srv, CuratorPath, &mcp.Tool{
		Name:        "set_project_state",
		Description: "Make a project active, paused or archived. An archived project is read only on explicit request.",
	}, h.setProjectState)
	addTool(h, srv, CuratorPath, &mcp.Tool{
		Name:        "history",
		Description: "List the states a file has held, with who wrote each and when. Each fingerprint can be restored.",
	}, h.history)
	addTool(h, srv, CuratorPath, &mcp.Tool{
		Name:        "restore",
		Description: "Return a file to an earlier state by fingerprint. The restore is itself a logged write.",
	}, h.restore)
}

// curatorSpace returns the space of the session for a curator write.
func (h *Hub) curatorSpace(ctx context.Context, c *call, handle, path string) (*notebook.Space, error) {
	s, err := c.requireSession(ctx, handle)
	if err != nil {
		return nil, err
	}
	if c.caller.Tier != identity.Curator {
		c.outcome = "denied_tier"
		return nil, errNotFound
	}
	return c.open(ctx, s.Space, path, identity.Write)
}

func (h *Hub) curatePage(ctx context.Context, c *call, in CuratePageInput) (WriteOutput, error) {
	path, err := notebook.Clean(in.Path)
	if err != nil {
		c.outcome = "not_found"
		return WriteOutput{}, errNotFound
	}
	sp, err := h.curatorSpace(ctx, c, in.Session, path)
	if err != nil {
		return WriteOutput{}, err
	}
	c.baseFP = in.BaseFingerprint
	res, err := sp.CuratePage(ctx, c.op(in.WriteID), notebook.PageRequest{Path: path, Text: in.Text, Base: in.BaseFingerprint})
	if err != nil {
		return WriteOutput{}, c.failed(ctx, err)
	}
	return c.accepted(ctx, res, in.Text), nil
}

func (h *Hub) move(ctx context.Context, c *call, in MoveInput) (MoveOutput, error) {
	from, err1 := notebook.Clean(in.From)
	to, err2 := notebook.Clean(in.To)
	if err1 != nil || err2 != nil {
		c.outcome = "not_found"
		return MoveOutput{}, errNotFound
	}
	sp, err := h.curatorSpace(ctx, c, in.Session, from)
	if err != nil {
		return MoveOutput{}, err
	}
	res, err := sp.Move(ctx, c.op(in.WriteID), from, to)
	if err != nil {
		return MoveOutput{}, c.failed(ctx, err)
	}
	w := c.accepted(ctx, res, "")
	out := MoveOutput{Path: w.Path, Fingerprint: w.Fingerprint, Duplicate: w.Duplicate}
	for _, g := range h.opts.Identity.GrantsUnder(ctx, sp.Slug(), from) {
		out.GrantsLeft = append(out.GrantsLeft, GrantLeft{Alias: g.Alias, Path: g.Grant.Path, Access: g.Grant.Access.String()})
	}
	return out, nil
}

func (h *Hub) setProjectState(ctx context.Context, c *call, in SetProjectStateInput) (WriteOutput, error) {
	if !notebook.SlugPattern.MatchString(in.Project) {
		c.outcome = "not_found"
		return WriteOutput{}, errNotFound
	}
	sp, err := h.curatorSpace(ctx, c, in.Session, projectPath(in.Project))
	if err != nil {
		return WriteOutput{}, err
	}
	res, err := sp.SetProjectState(ctx, c.op(in.WriteID), in.Project, in.State)
	if err != nil {
		return WriteOutput{}, c.failed(ctx, err)
	}
	return c.accepted(ctx, res, ""), nil
}

func (h *Hub) history(ctx context.Context, c *call, in HistoryInput) (HistoryOutput, error) {
	path, err := notebook.Clean(in.Path)
	if err != nil || c.caller.Tier != identity.Curator {
		c.outcome = "not_found"
		return HistoryOutput{}, errNotFound
	}
	sp, err := c.open(ctx, in.Space, path, identity.Read)
	if err != nil {
		return HistoryOutput{}, err
	}
	c.noteRead(ctx, in.Session, path)
	changes, err := sp.History(ctx, path)
	if err != nil {
		return HistoryOutput{}, c.failed(ctx, err)
	}
	out := HistoryOutput{Path: path, States: []HistoryState{}}
	for _, ch := range changes {
		out.States = append(out.States, HistoryState{Fingerprint: ch.Fingerprint, Alias: ch.Alias, Time: ch.Time, Event: ch.Event})
	}
	return out, nil
}

func (h *Hub) restore(ctx context.Context, c *call, in RestoreInput) (WriteOutput, error) {
	path, err := notebook.Clean(in.Path)
	if err != nil {
		c.outcome = "not_found"
		return WriteOutput{}, errNotFound
	}
	sp, err := h.curatorSpace(ctx, c, in.Session, path)
	if err != nil {
		return WriteOutput{}, err
	}
	res, err := sp.Restore(ctx, c.op(in.WriteID), path, in.Fingerprint)
	if err != nil {
		return WriteOutput{}, c.failed(ctx, err)
	}
	return c.accepted(ctx, res, ""), nil
}
