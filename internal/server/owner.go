package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/oauth"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// This file holds what the owner does through the admin path. No MCP tool
// reaches it.

const pausedKey = "state/paused"

type pausedState struct {
	Paused bool      `json:"paused"`
	Since  time.Time `json:"since"`
}

func (h *Hub) loadPaused(ctx context.Context) error {
	obj, err := h.opts.Instance.Read(ctx, pausedKey)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("server: read paused state: %w", err)
	}
	var st pausedState
	if err := json.Unmarshal(obj.Data, &st); err != nil {
		return fmt.Errorf("server: paused state: %w", err)
	}
	h.paused.Store(st.Paused)
	return nil
}

// Paused reports whether the hub refuses agents' writes.
func (h *Hub) Paused() bool { return h.paused.Load() }

// SetPaused pauses or resumes the hub. The state outlives a restart.
func (h *Hub) SetPaused(ctx context.Context, paused bool) error {
	if paused {
		// Refuse writes first, so a storage failure cannot leave them open.
		h.paused.Store(true)
	}
	data, _ := json.Marshal(pausedState{Paused: paused, Since: h.opts.Now().UTC()})
	if _, err := h.opts.Instance.Write(ctx, pausedKey, data, storage.Always()); err != nil {
		h.StorageFailed(ctx, "instance", err)
		return fmt.Errorf("server: save paused state: %w", err)
	}
	h.paused.Store(paused)
	return nil
}

// OwnerOp is a write the owner makes through hubctl.
func OwnerOp(tool, writeID string) notebook.Op {
	return notebook.Op{
		WriteID: writeID,
		Actor:   notebook.Actor{CredentialID: identity.OwnerAlias, Alias: identity.OwnerAlias},
		Tool:    tool,
		Curator: true,
	}
}

// RecordEvent appends an instance event, such as an enrolment, to the
// instance chain.
func (h *Hub) RecordEvent(ctx context.Context, event, credentialID, alias, detail, outcome string) error {
	_, err := h.instance.Append(ctx, audit.Record{
		Time: h.opts.Now().UTC(), Credential: credentialID, Alias: alias, Event: event, Detail: detail, Outcome: outcome,
	})
	if err != nil {
		h.StorageFailed(ctx, "instance", err)
	}
	return err
}

// Apps lists the apps that are connected through a sign-in. A hub without
// sign-in has none.
func (h *Hub) Apps() []oauth.App {
	if h.signIn == nil {
		return []oauth.App{}
	}
	return h.signIn.Apps()
}

// Disconnect ends one app's sign-in from its next request on.
func (h *Hub) Disconnect(ctx context.Context, id string) error {
	if h.signIn == nil {
		return oauth.ErrNoApp
	}
	return h.signIn.Disconnect(ctx, id)
}
