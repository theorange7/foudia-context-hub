package server

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const (
	maxIntent = 200
	maxLabel  = 64
)

// errNotFound is the one answer for a space or project that is missing and
// for one the caller may not read, so a denial reveals nothing.
var errNotFound = errors.New("not found: no such space or project, or no access to it")

// CheckInInput is the input of the check_in tool.
type CheckInInput struct {
	Space   string `json:"space" jsonschema:"the space to work in"`
	Project string `json:"project,omitempty" jsonschema:"the project slug, if the work belongs to one"`
	Intent  string `json:"intent" jsonschema:"one line that says what this session is for"`
	Label   string `json:"label,omitempty" jsonschema:"an optional label for a sub-agent, recorded as claimed"`
}

// CheckInOutput is the result of the check_in tool. It names the caller by
// alias only.
type CheckInOutput struct {
	Session     string `json:"session" jsonschema:"the session handle to pass to every later call"`
	Alias       string `json:"alias" jsonschema:"the name this agent is known by in the notebook"`
	Space       string `json:"space"`
	Project     string `json:"project,omitempty"`
	ContextKind string `json:"context_kind" jsonschema:"registry or brief"`
	Context     string `json:"context" jsonschema:"the project registry, or the project's brief when a project is named"`
}

func (h *Hub) addCheckIn() {
	mcp.AddTool(h.mcp, &mcp.Tool{
		Name:        "check_in",
		Description: "Call this first, before any other tool. Opens a work session in a space and returns the session handle to pass to every later call, your alias, and starting context: the project registry, or the project's brief when you name a project.",
	}, h.checkIn)
}

func (h *Hub) checkIn(ctx context.Context, req *mcp.CallToolRequest, in CheckInInput) (*mcp.CallToolResult, CheckInOutput, error) {
	start := h.opts.Now()
	caller, address, ok := callerOf(req)
	if !ok {
		return nil, CheckInOutput{}, errors.New("unauthenticated")
	}
	h.opts.Identity.Observe(ctx, caller, address, "")

	out, sessionHandle, outcome, err := h.doCheckIn(ctx, caller, in)

	// The audit record goes on the space's chain when the space exists, and
	// on the instance chain otherwise.
	rec := audit.Record{
		Time:       start.UTC(),
		Credential: caller.CredentialID,
		Alias:      caller.Alias,
		Session:    sessionHandle,
		Tool:       "check_in",
		Path:       projectPath(in.Project),
		Outcome:    outcome,
	}
	chain, container := h.instance, "instance"
	if sp, found := h.spaces[in.Space]; found {
		chain, container = sp.chain, in.Space
	}
	if _, aerr := chain.Append(context.WithoutCancel(ctx), rec); aerr != nil {
		h.storageFailed(ctx, container, aerr)
		if err == nil {
			// An unrecorded call must not succeed.
			err, outcome = errors.New("storage failure: the call was not recorded, try again"), "error"
			out = CheckInOutput{}
		}
	}

	h.opts.Logger.LogAttrs(ctx, slog.LevelInfo, "request",
		slog.String("request_id", newRequestID()),
		slog.String("alias", caller.Alias),
		slog.String("endpoint", AgentPath),
		slog.String("tool", "check_in"),
		slog.String("space", in.Space),
		slog.String("outcome", outcome),
		slog.Int64("latency_ms", h.opts.Now().Sub(start).Milliseconds()),
	)
	return nil, out, err
}

func (h *Hub) doCheckIn(ctx context.Context, caller identity.Caller, in CheckInInput) (out CheckInOutput, sessionHandle, outcome string, err error) {
	intent := strings.TrimSpace(in.Intent)
	switch {
	case intent == "" || len(intent) > maxIntent || strings.ContainsAny(intent, "\r\n"):
		return out, "", "invalid", errors.New("intent must be one line of 200 characters or fewer")
	case len(in.Label) > maxLabel || strings.ContainsAny(in.Label, "\r\n"):
		return out, "", "invalid", errors.New("label must be one line of 64 characters or fewer")
	case !slugPattern.MatchString(in.Space) || (in.Project != "" && !slugPattern.MatchString(in.Project)):
		return out, "", "not_found", errNotFound
	}

	path := projectPath(in.Project)
	if aerr := h.opts.Identity.Authorise(ctx, caller, in.Space, path, identity.Read); aerr != nil {
		outcome = "denied_scope"
		if errors.Is(aerr, identity.ErrDeniedTier) {
			outcome = "denied_tier"
		}
		return out, "", outcome, errNotFound
	}
	sp, found := h.spaces[in.Space]
	if !found {
		return out, "", "not_found", errNotFound
	}

	kind, key := "registry", "files/projects/index.md"
	if in.Project != "" {
		kind, key = "brief", "files/"+path+"brief.md"
	}
	obj, rerr := sp.store.Read(ctx, key)
	switch {
	case errors.Is(rerr, storage.ErrNotFound) && in.Project != "":
		return out, "", "not_found", errNotFound
	case errors.Is(rerr, storage.ErrNotFound):
		// A new space has no registry yet.
	case rerr != nil:
		h.storageFailed(ctx, in.Space, rerr)
		return out, "", "error", errors.New("storage failure: try again")
	}

	s, serr := h.sessions.Open(caller.CredentialID, caller.Alias, in.Space, in.Project, intent, in.Label)
	if serr != nil {
		return out, "", "error", errors.New("could not open a session")
	}
	return CheckInOutput{
		Session:     s.Handle,
		Alias:       caller.Alias,
		Space:       in.Space,
		Project:     in.Project,
		ContextKind: kind,
		Context:     string(obj.Data),
	}, s.Handle, "ok", nil
}

func projectPath(project string) string {
	if project == "" {
		return ""
	}
	return "projects/" + project + "/"
}

func callerOf(req *mcp.CallToolRequest) (identity.Caller, string, bool) {
	if req == nil || req.Extra == nil || req.Extra.TokenInfo == nil {
		return identity.Caller{}, "", false
	}
	caller, ok := req.Extra.TokenInfo.Extra[extraCaller].(identity.Caller)
	address, _ := req.Extra.TokenInfo.Extra[extraAddress].(string)
	return caller, address, ok
}
