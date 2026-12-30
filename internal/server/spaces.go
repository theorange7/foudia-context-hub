package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// descriptionPrefix is where the instance container keeps what the owner
// says about each space.
const descriptionPrefix = "registry/spaces/"

// MaxDescription is how long a space's description can be.
const MaxDescription = 200

type spaceNote struct {
	Description string `json:"description"`
}

// SpaceView is one space as an agent sees it.
type SpaceView struct {
	Name        string `json:"name" jsonschema:"what to pass as space to the other tools"`
	Description string `json:"description,omitempty" jsonschema:"what the owner keeps there"`
	Access      string `json:"access" jsonschema:"read, write, or partial when it differs by folder or file"`
}

// SpacesInput is the input of the spaces tool. It takes nothing.
type SpacesInput struct{}

// SpacesOutput lists the spaces a caller can use.
type SpacesOutput struct {
	Spaces []SpaceView `json:"spaces"`
}

// spacesView lists the spaces the caller can read something in. It does not
// mention any other.
func (h *Hub) spacesView(ctx context.Context, c *call, _ SpacesInput) (SpacesOutput, error) {
	out := SpacesOutput{Spaces: []SpaceView{}}
	for _, slug := range h.SpaceSlugs() {
		if access := h.opts.Identity.Extent(ctx, c.caller, slug); access != "" {
			out.Spaces = append(out.Spaces, SpaceView{Name: slug, Description: h.Description(slug), Access: access})
		}
	}
	return out, nil
}

func (h *Hub) loadDescriptions(ctx context.Context) error {
	h.descriptions = map[string]string{}
	for slug := range h.homes {
		obj, err := h.opts.Instance.Read(ctx, descriptionPrefix+slug+".json")
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("server: read the description of space %s: %w", slug, err)
		}
		var n spaceNote
		if err := json.Unmarshal(obj.Data, &n); err != nil {
			return fmt.Errorf("server: the description of space %s: %w", slug, err)
		}
		h.descriptions[slug] = n.Description
	}
	return nil
}

// Description is what the owner says a space is for, or empty.
func (h *Hub) Description(slug string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.descriptions[slug]
}

// CheckDescription reports what is wrong with a description, or nil.
func CheckDescription(text string) error {
	if len(text) > MaxDescription || text != strings.TrimSpace(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return fmt.Errorf("a description is one line of up to %d bytes", MaxDescription)
	}
	return nil
}

// Describe sets a space's description. It outlives a restart.
func (h *Hub) Describe(ctx context.Context, slug, text string) error {
	h.arranging.Lock()
	defer h.arranging.Unlock()
	if _, ok := h.Space(slug); !ok {
		return fmt.Errorf("server: there is no space named %q", slug)
	}
	if err := CheckDescription(text); err != nil {
		return err
	}
	if err := h.saveDescription(ctx, slug, text); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.descriptions[slug] = text
	return nil
}

func (h *Hub) saveDescription(ctx context.Context, slug, text string) error {
	data, err := json.Marshal(spaceNote{Description: text})
	if err != nil {
		return err
	}
	if _, err := h.opts.Instance.Write(ctx, descriptionPrefix+slug+".json", data, storage.Always()); err != nil {
		return fmt.Errorf("server: save the description: %w", err)
	}
	return nil
}
