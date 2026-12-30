package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/notebook"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// This file holds which spaces the hub serves. The config names some of them
// and their containers. It also names spare containers, and the owner turns
// one into a space, or closes a space, while the hub runs.

const layoutKey = "state/spaces"

// layout is what the owner changed since the config was written.
type layout struct {
	// Named maps a spare container to the space it became.
	Named map[string]string `json:"named"`
	// Closed maps a space that is not served to the time it was closed.
	Closed map[string]time.Time `json:"closed"`
}

func (l layout) clone() layout {
	return layout{Named: maps.Clone(l.Named), Closed: maps.Clone(l.Closed)}
}

// home is where a space's files are.
type home struct {
	files, locked storage.Store
	container     string // empty when the hub was not told
	spare         bool
}

// ErrSpace is a change to the spaces that the owner has to put differently.
var ErrSpace = errors.New("the spaces cannot change that way")

// spaceError is an ErrSpace that says only what to do about it.
type spaceError string

func (e spaceError) Error() string   { return string(e) }
func (spaceError) Is(err error) bool { return err == ErrSpace }

func refuseSpace(format string, args ...any) error { return spaceError(fmt.Sprintf(format, args...)) }

// ClosedSpace is a space that keeps its files and is not served.
type ClosedSpace struct {
	Name  string
	Since time.Time
	// Container is empty when the hub was not told its name.
	Container string
	// Spare says that the space was made from a spare.
	Spare bool
}

func (h *Hub) loadLayout(ctx context.Context) error {
	h.layout = layout{Named: map[string]string{}, Closed: map[string]time.Time{}}
	obj, err := h.opts.Instance.Read(ctx, layoutKey)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("server: read the list of spaces: %w", err)
	}
	if err == nil {
		if err := json.Unmarshal(obj.Data, &h.layout); err != nil {
			return fmt.Errorf("server: the list of spaces: %w", err)
		}
		if h.layout.Named == nil || h.layout.Closed == nil {
			return errors.New("server: the list of spaces is not whole")
		}
	}
	for slug, files := range h.opts.Spaces {
		h.homes[slug] = home{files: files, locked: h.opts.Locked[slug], container: h.opts.Containers[slug]}
	}
	for container, slug := range h.layout.Named {
		_, closed := h.layout.Closed[slug]
		if _, there := h.opts.Spares[container]; closed && !there {
			// The owner deleted the space for good, and took its container
			// out of the config.
			continue
		}
		if _, taken := h.homes[slug]; taken {
			return fmt.Errorf("server: the config has a space %q, and so has the spare container %s. Take the space out of the config, or give it another name", slug, container)
		}
		files, ok := h.opts.Spares[container]
		if !ok {
			return fmt.Errorf("server: the space %q is in the container %s, and the config has no such spare or no key for it", slug, container)
		}
		h.homes[slug] = home{files: files, container: container, spare: true}
	}
	for slug, at := range h.homes {
		if !notebook.SlugPattern.MatchString(slug) {
			return fmt.Errorf("server: space slug %q is not valid", slug)
		}
		if _, closed := h.layout.Closed[slug]; closed {
			continue
		}
		if h.spaces[slug], err = h.openSpace(ctx, slug, at); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hub) openSpace(ctx context.Context, slug string, at home) (*notebook.Space, error) {
	sp, err := notebook.Open(ctx, slug, at.files, at.locked, h.opts.Now)
	if err != nil {
		return nil, fmt.Errorf("server: space %s: %w", slug, err)
	}
	return sp, nil
}

func (h *Hub) saveLayout(ctx context.Context, l layout) error {
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := h.opts.Instance.Write(ctx, layoutKey, data, storage.Always()); err != nil {
		h.StorageFailed(ctx, "instance", err)
		return fmt.Errorf("server: save the list of spaces: %w", err)
	}
	return nil
}

// SpaceSlugs lists the spaces the hub serves.
func (h *Hub) SpaceSlugs() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return slices.Sorted(maps.Keys(h.spaces))
}

// Space returns the notebook of a space the hub serves.
func (h *Hub) Space(slug string) (*notebook.Space, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sp, ok := h.spaces[slug]
	return sp, ok
}

// ClosedSpaces lists the spaces that are kept and not served.
func (h *Hub) ClosedSpaces() []ClosedSpace {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := []ClosedSpace{}
	for _, slug := range slices.Sorted(maps.Keys(h.layout.Closed)) {
		if at, ok := h.homes[slug]; ok {
			out = append(out, ClosedSpace{Name: slug, Since: h.layout.Closed[slug], Container: at.container, Spare: at.spare})
		}
	}
	return out
}

// Spares lists the containers that can still become a space.
func (h *Hub) Spares() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := []string{}
	for _, container := range slices.Sorted(maps.Keys(h.opts.Spares)) {
		if _, used := h.layout.Named[container]; !used {
			out = append(out, container)
		}
	}
	return out
}

// CheckNewSpace reports whether AddSpace would take a name and description.
func (h *Hub) CheckNewSpace(slug, description string) error {
	if !notebook.SlugPattern.MatchString(slug) {
		return refuseSpace("a space's name is small letters, digits and hyphens, such as garden")
	}
	if err := CheckDescription(description); err != nil {
		return refuseSpace("%s", err)
	}
	h.mu.RLock()
	_, taken := h.homes[slug]
	_, open := h.spaces[slug]
	h.mu.RUnlock()
	switch {
	case taken && !open:
		return refuseSpace("a closed space is named %q. Reopen it, or pick another name", slug)
	case taken:
		return refuseSpace("there is a space named %q already", slug)
	case len(h.Spares()) == 0:
		return refuseSpace("no spare bucket is left. Make more with hubctl space spares")
	}
	return nil
}

// AddSpace turns a spare container into a space and serves it. It returns
// the container.
func (h *Hub) AddSpace(ctx context.Context, slug, description string) (string, error) {
	h.arranging.Lock()
	defer h.arranging.Unlock()
	if err := h.CheckNewSpace(slug, description); err != nil {
		return "", err
	}
	var at home
	for _, container := range h.Spares() {
		page, err := h.opts.Spares[container].List(ctx, "", "", 1)
		if err != nil {
			return "", fmt.Errorf("server: look into the spare container %s: %w", container, err)
		}
		if len(page.Keys) == 0 {
			at = home{files: h.opts.Spares[container], container: container, spare: true}
			break
		}
		// What is there belongs to something else, and must not turn up in
		// a new space.
		h.opts.Logger.WarnContext(ctx, "a spare container is not empty, and is passed over", "container", container)
	}
	if at.files == nil {
		return "", refuseSpace("every spare bucket that is left holds files already. Make more with hubctl space spares")
	}
	if err := h.saveDescription(ctx, slug, description); err != nil {
		return "", err
	}
	next := h.layout.clone()
	// A space of this name that was deleted for good may still be on file.
	maps.DeleteFunc(next.Named, func(_, named string) bool { return named == slug })
	next.Named[at.container] = slug
	delete(next.Closed, slug)
	sp, err := h.openSpace(ctx, slug, at)
	if err != nil {
		return "", err
	}
	if err := h.saveLayout(ctx, next); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.layout, h.homes[slug], h.spaces[slug], h.descriptions[slug] = next, at, sp, description
	return at.container, nil
}

// CheckCloseSpace reports whether CloseSpace would close a space.
func (h *Hub) CheckCloseSpace(slug string) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if _, open := h.spaces[slug]; !open {
		return refuseSpace("there is no open space named %q", slug)
	}
	if len(h.spaces) == 1 {
		return refuseSpace("%s is the only open space, and the hub needs one", slug)
	}
	return nil
}

// CloseSpace stops serving a space from the next request on. Its files stay.
func (h *Hub) CloseSpace(ctx context.Context, slug string) error {
	h.arranging.Lock()
	defer h.arranging.Unlock()
	if err := h.CheckCloseSpace(slug); err != nil {
		return err
	}
	next := h.layout.clone()
	next.Closed[slug] = h.opts.Now().UTC()
	if err := h.saveLayout(ctx, next); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// A write that began before this may still be running. The notebook is
	// kept, so that a reopened space goes on with the same sequence.
	h.shut[slug] = h.spaces[slug]
	delete(h.spaces, slug)
	h.layout = next
	return nil
}

// ReopenSpace serves a closed space again.
func (h *Hub) ReopenSpace(ctx context.Context, slug string) error {
	h.arranging.Lock()
	defer h.arranging.Unlock()
	if !slices.ContainsFunc(h.ClosedSpaces(), func(s ClosedSpace) bool { return s.Name == slug }) {
		return refuseSpace("there is no closed space named %q", slug)
	}
	sp := h.shut[slug]
	if sp == nil {
		var err error
		if sp, err = h.openSpace(ctx, slug, h.homes[slug]); err != nil {
			return err
		}
	}
	next := h.layout.clone()
	delete(next.Closed, slug)
	if err := h.saveLayout(ctx, next); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.layout, h.spaces[slug] = next, sp
	delete(h.shut, slug)
	return nil
}
