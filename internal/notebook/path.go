// Package notebook holds the documents of one space and applies the write
// rules. One sequencer per space orders its writes.
package notebook

import (
	"errors"
	"regexp"
	"strings"
)

// Kind sets a document's write rule.
type Kind string

const (
	// Entry is created once and never edited.
	Entry Kind = "entry"
	// Curated is edited by the curator only.
	Curated Kind = "curated"
	// Shared is edited by naming the fingerprint the edit was based on.
	Shared Kind = "shared"
	// Registry is the project registry, which the hub maintains.
	Registry Kind = "registry"
	// Trash holds deleted files until an admin purges them.
	Trash Kind = "trash"
)

// RegistryPath is the hub-maintained list of projects in a space.
const RegistryPath = "projects/index.md"

// ErrBadPath means a path is not a normal path inside the space.
var ErrBadPath = errors.New("notebook: bad path")

var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// SlugPattern matches a space or project slug.
var SlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Clean normalises a file path and confines it to the space. Paths use
// forward slashes, ASCII segments and the .md suffix.
func Clean(path string) (string, error) {
	p, err := cleanSegments(path)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(p, ".md") {
		return "", ErrBadPath
	}
	return p, nil
}

// CleanPrefix normalises a folder prefix. The empty prefix is the space.
func CleanPrefix(prefix string) (string, error) {
	if prefix == "" || prefix == "/" {
		return "", nil
	}
	p, err := cleanSegments(strings.TrimSuffix(prefix, "/"))
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(p, ".md") {
		return p, nil
	}
	return p + "/", nil
}

func cleanSegments(path string) (string, error) {
	if path == "" || len(path) > 400 || strings.HasPrefix(path, "/") {
		return "", ErrBadPath
	}
	for _, seg := range strings.Split(path, "/") {
		// The pattern refuses empty segments, dot segments, backslashes,
		// control characters and anything outside ASCII.
		if !segmentPattern.MatchString(seg) || strings.Contains(seg, "..") {
			return "", ErrBadPath
		}
	}
	return path, nil
}

// ProjectOf returns the project slug a path belongs to, or "".
func ProjectOf(path string) string {
	rest, ok := strings.CutPrefix(path, "projects/")
	if !ok {
		return ""
	}
	slug, _, found := strings.Cut(rest, "/")
	if !found {
		return ""
	}
	return slug
}

// Origin returns the path a file in trash had before it was deleted, and any
// other path unchanged.
func Origin(path string) string {
	for strings.HasPrefix(path, "trash/") {
		path = strings.TrimPrefix(path, "trash/")
	}
	return path
}

// EntryDir returns the folder an entry lands in, and false for an unknown
// type. The hub checks a caller's access on this folder.
func EntryDir(project, entryType string) (string, bool) {
	folder, ok := entryFolder[entryType]
	if project == "" {
		return "inbox/", ok
	}
	return "projects/" + project + "/" + folder + "/", ok
}

var entryFolders = map[string]bool{"notes": true, "decisions": true, "sessions": true, "claims": true}

// KindOf returns the kind a path has by its place in the layout. A stored
// stamp can make a page under a project curated.
func KindOf(path string) Kind {
	switch {
	case path == RegistryPath:
		return Registry
	case strings.HasPrefix(path, "trash/"):
		return Trash
	case strings.HasPrefix(path, "inbox/"):
		return Entry
	}
	if slug := ProjectOf(path); slug != "" {
		rest := strings.TrimPrefix(path, "projects/"+slug+"/")
		if rest == "brief.md" {
			return Curated
		}
		if folder, _, found := strings.Cut(rest, "/"); found && entryFolders[folder] {
			return Entry
		}
	}
	return Shared
}
