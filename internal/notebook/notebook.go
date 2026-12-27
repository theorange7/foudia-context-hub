package notebook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// MaxText is the largest document the notebook accepts, in bytes.
const MaxText = 100_000

var (
	// ErrNotFound means the file, project or content copy does not exist.
	ErrNotFound = errors.New("notebook: not found")
	// ErrExists means a create met something already there.
	ErrExists = errors.New("notebook: already exists")
	// ErrRule means the document's kind does not allow the write.
	ErrRule = errors.New("notebook: the document's write rule refuses this")
	// ErrInvalid means the request breaks a rule of its own.
	ErrInvalid = errors.New("notebook: invalid request")
	// ErrArchived means the project is archived.
	ErrArchived = errors.New("notebook: project is archived")
)

// StaleError rejects an edit that was not based on the current text. It
// carries the current document so the caller can catch up.
type StaleError struct{ Current Doc }

func (*StaleError) Error() string { return "notebook: stale edit" }

// Actor is who a write is stamped with.
type Actor struct {
	CredentialID string
	Alias        string
}

// Op identifies one write operation. A repeated WriteID from the same
// credential returns the first result.
type Op struct {
	WriteID string
	Actor   Actor
	Session string
	Tool    string
	// Curator lifts the rules that bind writers.
	Curator bool
}

// Stamp is kept beside a file, outside its Markdown body.
type Stamp struct {
	Kind         Kind       `json:"kind"`
	Type         string     `json:"type,omitempty"`
	Title        string     `json:"title,omitempty"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	EditedBy     string     `json:"edited_by"`
	EditedAt     time.Time  `json:"edited_at"`
	Fingerprint  string     `json:"fingerprint"`
	SupersededBy string     `json:"superseded_by,omitempty"`
	Expires      *time.Time `json:"expires,omitempty"`
}

// Doc is a file and its stamp.
type Doc struct {
	Path        string
	Text        string
	Fingerprint string
	Stamp       Stamp
}

// Result is what an accepted write returns.
type Result struct {
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
	// Duplicate is true when the write ID was seen before and this is the
	// first result again.
	Duplicate bool `json:"-"`
}

// Project is a unit of work inside one space.
type Project struct {
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Summary   string    `json:"summary"`
	State     string    `json:"state"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
}

// Project states.
const (
	Active   = "active"
	Paused   = "paused"
	Archived = "archived"
)

// Change is one accepted write, as the audit chain recorded it.
type Change struct {
	Path        string
	Alias       string
	Time        time.Time
	Fingerprint string
	Event       string
}

// Fingerprint is the SHA-256 of a file's text, in hex. It is what agents
// see. The store's own version token stays inside the hub.
func Fingerprint(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Space is the notebook of one space.
type Space struct {
	slug   string
	files  storage.Store
	locked storage.Store
	chain  *audit.Chain
	now    func() time.Time

	// mu is the sequencer: it orders every write in the space.
	mu sync.Mutex
	// unsettled is true after a write failed part way. The next write
	// finishes it first.
	unsettled bool
}

// Open opens a space. Content copies and the audit chain go to locked,
// which is the same container as files on a store with a prefix lock.
func Open(ctx context.Context, slug string, files, locked storage.Store, now func() time.Time) (*Space, error) {
	if locked == nil {
		locked = files
	}
	if now == nil {
		now = time.Now
	}
	chain, err := audit.Open(ctx, locked)
	if err != nil {
		return nil, err
	}
	s := &Space{slug: slug, files: files, locked: locked, chain: chain, now: now}
	if err := s.Reconcile(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Slug returns the space's slug.
func (s *Space) Slug() string { return s.slug }

// Chain returns the space's audit chain.
func (s *Space) Chain() *audit.Chain { return s.chain }

func fileKey(path string) string  { return "files/" + path }
func stampKey(path string) string { return "meta/" + path + ".json" }
func copyKey(fp string) string    { return "copies/" + fp }
func projectKey(slug string) string {
	return "projects/" + slug + ".json"
}

var writeIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)

func writeKey(op Op) string {
	sum := sha256.Sum256([]byte(op.Actor.CredentialID + "\x00" + op.WriteID))
	return "writes/" + hex.EncodeToString(sum[:]) + ".json"
}

// once runs fn unless the write ID was used before, in which case it
// returns the first result. The caller holds the sequencer.
func (s *Space) once(ctx context.Context, op Op, fn func() (Result, error)) (Result, error) {
	if !writeIDPattern.MatchString(op.WriteID) {
		return Result{}, fmt.Errorf("%w: write_id must be 8 to 128 characters of letters, digits and . _ : -", ErrInvalid)
	}
	if s.unsettled {
		if err := s.Reconcile(ctx); err != nil {
			return Result{}, err
		}
	}
	key := writeKey(op)
	if obj, err := s.files.Read(ctx, key); err == nil {
		var first Result
		if err := json.Unmarshal(obj.Data, &first); err != nil {
			return Result{}, fmt.Errorf("notebook: stored result: %w", err)
		}
		first.Duplicate = true
		return first, nil
	} else if !errors.Is(err, storage.ErrNotFound) {
		return Result{}, err
	}
	res, err := fn()
	if err != nil {
		return Result{}, err
	}
	data, _ := json.Marshal(res)
	if _, err := s.files.Write(ctx, key, data, storage.IfAbsent()); err != nil {
		return Result{}, fmt.Errorf("notebook: record write id: %w", err)
	}
	return res, nil
}

func (s *Space) stamp(ctx context.Context, path string) (Stamp, bool, error) {
	obj, err := s.files.Read(ctx, stampKey(path))
	if errors.Is(err, storage.ErrNotFound) {
		return Stamp{}, false, nil
	}
	if err != nil {
		return Stamp{}, false, err
	}
	var st Stamp
	if err := json.Unmarshal(obj.Data, &st); err != nil {
		return Stamp{}, false, fmt.Errorf("notebook: stamp of %s: %w", path, err)
	}
	return st, true, nil
}

func (s *Space) saveStamp(ctx context.Context, path string, st Stamp) error {
	data, _ := json.Marshal(st)
	_, err := s.files.Write(ctx, stampKey(path), data, storage.Always())
	return err
}

// Read returns a file and its stamp. It appends no audit record.
func (s *Space) Read(ctx context.Context, path string) (Doc, error) {
	obj, err := s.files.Read(ctx, fileKey(path))
	if errors.Is(err, storage.ErrNotFound) {
		return Doc{}, ErrNotFound
	}
	if err != nil {
		return Doc{}, err
	}
	text := string(obj.Data)
	st, ok, err := s.stamp(ctx, path)
	if err != nil {
		return Doc{}, err
	}
	if !ok {
		st = Stamp{Kind: KindOf(path)}
	}
	st.Fingerprint = Fingerprint(text)
	return Doc{Path: path, Text: text, Fingerprint: st.Fingerprint, Stamp: st}, nil
}

func (s *Space) exists(ctx context.Context, path string) (Doc, bool, error) {
	doc, err := s.Read(ctx, path)
	if errors.Is(err, ErrNotFound) {
		return Doc{}, false, nil
	}
	return doc, err == nil, err
}

// put lands one accepted write in the order the design fixes: content
// copy, audit record, file. The audit record is the commit point. A file
// write that fails after it is finished by Reconcile on the next start.
func (s *Space) put(ctx context.Context, op Op, path, text, base string, mutate func(st *Stamp)) (string, error) {
	if len(text) > MaxText {
		return "", fmt.Errorf("%w: text is over %d bytes", ErrInvalid, MaxText)
	}
	fp := Fingerprint(text)
	if _, err := s.locked.Write(ctx, copyKey(fp), []byte(text), storage.IfAbsent()); err != nil && !errors.Is(err, storage.ErrPrecondition) {
		return "", fmt.Errorf("notebook: content copy: %w", err)
	}
	now := s.now().UTC()
	s.unsettled = true
	if _, err := s.chain.Append(ctx, audit.Record{
		Time:       now,
		Credential: op.Actor.CredentialID,
		Alias:      op.Actor.Alias,
		Session:    op.Session,
		Tool:       op.Tool,
		Event:      "write",
		Path:       path,
		BaseFP:     base,
		NewFP:      fp,
		Outcome:    "ok",
	}); err != nil {
		return "", err
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if _, err = s.files.Write(ctx, fileKey(path), []byte(text), storage.Always()); err == nil {
			break
		}
	}
	if err != nil {
		return "", fmt.Errorf("notebook: file write: %w", err)
	}
	st, existed, err := s.stamp(ctx, path)
	if err != nil {
		return "", err
	}
	if !existed {
		st = Stamp{Kind: KindOf(path), CreatedBy: op.Actor.Alias, CreatedAt: now}
	}
	st.EditedBy, st.EditedAt, st.Fingerprint = op.Actor.Alias, now, fp
	if mutate != nil {
		mutate(&st)
	}
	if err := s.saveStamp(ctx, path, st); err != nil {
		return "", fmt.Errorf("notebook: stamp write: %w", err)
	}
	s.unsettled = false
	return fp, nil
}

// remove deletes a file and its stamp, with an audit record first.
func (s *Space) remove(ctx context.Context, op Op, path, base string) error {
	s.unsettled = true
	if _, err := s.chain.Append(ctx, audit.Record{
		Time:       s.now().UTC(),
		Credential: op.Actor.CredentialID,
		Alias:      op.Actor.Alias,
		Session:    op.Session,
		Tool:       op.Tool,
		Event:      "remove",
		Path:       path,
		BaseFP:     base,
		Outcome:    "ok",
	}); err != nil {
		return err
	}
	return s.finishRemove(ctx, path)
}

func (s *Space) finishRemove(ctx context.Context, path string) error {
	if err := s.files.Delete(ctx, fileKey(path)); err != nil {
		return err
	}
	if err := s.files.Delete(ctx, stampKey(path)); err != nil {
		return err
	}
	s.unsettled = false
	return nil
}

// Reconcile checks the newest record that changed a file against the file
// it names, and finishes a write that was cut short. No write starts until
// the one before it is whole, so only the newest can be unfinished. Records
// of reads and refusals may follow it.
func (s *Space) Reconcile(ctx context.Context) error {
	if err := s.chain.Settle(ctx); err != nil {
		return err
	}
	last := s.chain.LastWrite()
	if last == 0 {
		s.unsettled = false
		return nil
	}
	rec, err := s.chain.Read(ctx, last)
	if err != nil {
		return err
	}
	switch rec.Event {
	case "write":
		doc, ok, err := s.exists(ctx, rec.Path)
		if err != nil {
			return err
		}
		st, existed, err := s.stamp(ctx, rec.Path)
		if err != nil {
			return err
		}
		if ok && doc.Fingerprint == rec.NewFP && existed && st.Fingerprint == rec.NewFP {
			s.unsettled = false
			return nil
		}
		copied, err := s.locked.Read(ctx, copyKey(rec.NewFP))
		if err != nil {
			return fmt.Errorf("notebook: reconcile %s: content copy %s: %w", rec.Path, rec.NewFP, err)
		}
		if _, err := s.files.Write(ctx, fileKey(rec.Path), copied.Data, storage.Always()); err != nil {
			return err
		}
		if !existed {
			st = Stamp{Kind: KindOf(rec.Path), CreatedBy: rec.Alias, CreatedAt: rec.Time}
		}
		st.EditedBy, st.EditedAt, st.Fingerprint = rec.Alias, rec.Time, rec.NewFP
		if err := s.saveStamp(ctx, rec.Path, st); err != nil {
			return err
		}
		s.unsettled = false
	case "remove":
		return s.finishRemove(ctx, rec.Path)
	}
	return nil
}

// Project returns one project.
func (s *Space) Project(ctx context.Context, slug string) (Project, error) {
	obj, err := s.files.Read(ctx, projectKey(slug))
	if errors.Is(err, storage.ErrNotFound) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, err
	}
	var p Project
	if err := json.Unmarshal(obj.Data, &p); err != nil {
		return Project{}, err
	}
	return p, nil
}

// Projects lists every project in the space by slug.
func (s *Space) Projects(ctx context.Context) ([]Project, error) {
	var out []Project
	cursor := ""
	for {
		page, err := s.files.List(ctx, "projects/", cursor, 1000)
		if err != nil {
			return nil, err
		}
		for _, k := range page.Keys {
			slug := strings.TrimSuffix(strings.TrimPrefix(k, "projects/"), ".json")
			if strings.Contains(slug, "/") {
				continue
			}
			p, err := s.Project(ctx, slug)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

// gate checks that a path's project exists and accepts the write.
func (s *Space) gate(ctx context.Context, op Op, path string) error {
	slug := ProjectOf(path)
	if slug == "" {
		return nil
	}
	p, err := s.Project(ctx, slug)
	if err != nil {
		return err
	}
	if p.State == Archived && !op.Curator {
		return ErrArchived
	}
	return nil
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func (s *Space) rebuildRegistry(ctx context.Context, op Op) error {
	projects, err := s.Projects(ctx)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Projects\n\n")
	for _, p := range projects {
		fmt.Fprintf(&b, "- `%s` (%s): %s. %s\n", p.Slug, p.State, oneLine(p.Name), oneLine(p.Summary))
	}
	_, err = s.put(ctx, op, RegistryPath, b.String(), "", func(st *Stamp) { st.Kind = Registry })
	return err
}

// CreateProject adds a project, its brief and its line in the registry.
func (s *Space) CreateProject(ctx context.Context, op Op, slug, name, summary string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		name, summary = oneLine(name), oneLine(summary)
		if !SlugPattern.MatchString(slug) || name == "" || len(name) > 100 || len(summary) > 300 {
			return Result{}, fmt.Errorf("%w: a project needs a slug, a name of 100 characters or fewer and a summary of 300 or fewer", ErrInvalid)
		}
		p := Project{Slug: slug, Name: name, Summary: summary, State: Active, CreatedBy: op.Actor.Alias, Created: s.now().UTC()}
		data, _ := json.Marshal(p)
		if _, err := s.files.Write(ctx, projectKey(slug), data, storage.IfAbsent()); err != nil {
			if errors.Is(err, storage.ErrPrecondition) {
				return Result{}, ErrExists
			}
			return Result{}, err
		}
		path := "projects/" + slug + "/brief.md"
		fp, err := s.put(ctx, op, path, "# "+name+"\n\n"+summary+"\n", "", func(st *Stamp) { st.Kind = Curated })
		if err != nil {
			return Result{}, err
		}
		if err := s.rebuildRegistry(ctx, op); err != nil {
			return Result{}, err
		}
		return Result{Path: path, Fingerprint: fp}, nil
	})
}

// SetProjectState makes a project active, paused or archived.
func (s *Space) SetProjectState(ctx context.Context, op Op, slug, state string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		if state != Active && state != Paused && state != Archived {
			return Result{}, fmt.Errorf("%w: state must be active, paused or archived", ErrInvalid)
		}
		p, err := s.Project(ctx, slug)
		if err != nil {
			return Result{}, err
		}
		p.State = state
		data, _ := json.Marshal(p)
		if _, err := s.files.Write(ctx, projectKey(slug), data, storage.Always()); err != nil {
			return Result{}, err
		}
		if err := s.rebuildRegistry(ctx, op); err != nil {
			return Result{}, err
		}
		doc, err := s.Read(ctx, RegistryPath)
		if err != nil {
			return Result{}, err
		}
		return Result{Path: RegistryPath, Fingerprint: doc.Fingerprint}, nil
	})
}

// EntryRequest describes one entry.
type EntryRequest struct {
	Project string
	// Type is note, log, decision, claim or checkpoint.
	Type  string
	Title string
	Text  string
	// Supersedes is the path of the earlier decision or claim this entry
	// replaces.
	Supersedes string
	Expires    *time.Time
}

var entryFolder = map[string]string{
	"note":       "notes",
	"log":        "notes",
	"decision":   "decisions",
	"claim":      "claims",
	"checkpoint": "sessions",
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func titleSlug(title string) string {
	slug := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(title), "-"), "-")
	if len(slug) > 40 {
		slug = strings.Trim(slug[:40], "-")
	}
	return slug
}

// AddEntry creates one entry. An entry is created once and never edited.
// With no project it lands in the inbox.
func (s *Space) AddEntry(ctx context.Context, op Op, req EntryRequest) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		folder, ok := entryFolder[req.Type]
		if !ok {
			return Result{}, fmt.Errorf("%w: type must be note, log, decision or claim", ErrInvalid)
		}
		if strings.TrimSpace(req.Text) == "" {
			return Result{}, fmt.Errorf("%w: text is empty", ErrInvalid)
		}
		if req.Type == "claim" && req.Expires == nil && req.Supersedes == "" {
			return Result{}, fmt.Errorf("%w: a claim needs an expiry", ErrInvalid)
		}
		if req.Supersedes != "" && req.Type != "decision" && req.Type != "claim" {
			return Result{}, fmt.Errorf("%w: only a decision or a claim supersedes another", ErrInvalid)
		}
		dir := "inbox/"
		if req.Project != "" {
			if !SlugPattern.MatchString(req.Project) {
				return Result{}, ErrNotFound
			}
			dir = "projects/" + req.Project + "/" + folder + "/"
		}
		if err := s.gate(ctx, op, dir+"x.md"); err != nil {
			return Result{}, err
		}

		var earlier Stamp
		if req.Supersedes != "" {
			old, err := Clean(req.Supersedes)
			if err != nil {
				return Result{}, ErrNotFound
			}
			req.Supersedes = old
			doc, err := s.Read(ctx, old)
			if err != nil {
				return Result{}, err
			}
			earlier = doc.Stamp
			switch {
			case earlier.Kind != Entry || earlier.Type != req.Type || ProjectOf(old) != req.Project:
				return Result{}, fmt.Errorf("%w: supersedes must name a %s in the same project", ErrInvalid, req.Type)
			case earlier.SupersededBy != "":
				return Result{}, fmt.Errorf("%w: that %s is already superseded by %s", ErrInvalid, req.Type, earlier.SupersededBy)
			}
		}

		now := s.now().UTC()
		id := sha256.Sum256([]byte(op.Actor.CredentialID + "\x00" + op.WriteID))
		name := now.Format("20060102-150405") + "-" + hex.EncodeToString(id[:4])
		if t := titleSlug(req.Title); t != "" {
			name += "-" + t
		}
		path := dir + name + ".md"
		if _, exists, err := s.exists(ctx, path); err != nil {
			return Result{}, err
		} else if exists {
			return Result{}, ErrExists
		}
		fp, err := s.put(ctx, op, path, req.Text, "", func(st *Stamp) {
			st.Kind, st.Type, st.Title, st.Expires = Entry, req.Type, oneLine(req.Title), req.Expires
		})
		if err != nil {
			return Result{}, err
		}
		if req.Supersedes != "" {
			// The earlier entry keeps its text. Only its stamp changes.
			if _, err := s.chain.Append(ctx, audit.Record{
				Time: now, Credential: op.Actor.CredentialID, Alias: op.Actor.Alias, Session: op.Session,
				Tool: op.Tool, Event: "supersede", Path: req.Supersedes, BaseFP: earlier.Fingerprint, Outcome: "ok",
			}); err != nil {
				return Result{}, err
			}
			earlier.SupersededBy = path
			if err := s.saveStamp(ctx, req.Supersedes, earlier); err != nil {
				return Result{}, err
			}
		}
		return Result{Path: path, Fingerprint: fp}, nil
	})
}

// PageRequest describes an edit to a page.
type PageRequest struct {
	Path string
	Text string
	// Base is the fingerprint the edit was based on. Empty means the page
	// must not exist yet.
	Base   string
	Delete bool
}

// EditPage creates, edits or deletes a shared page. An edit names the
// fingerprint it was based on, and a stale edit is rejected with the
// current text. Delete moves the file to trash.
func (s *Space) EditPage(ctx context.Context, op Op, req PageRequest) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		cur, exists, err := s.exists(ctx, req.Path)
		if err != nil {
			return Result{}, err
		}
		kind := KindOf(req.Path)
		if exists {
			kind = cur.Stamp.Kind
		}
		switch {
		case kind == Registry || kind == Trash:
			return Result{}, ErrRule
		case kind != Shared && !(op.Curator && req.Delete):
			return Result{}, ErrRule
		}
		if err := s.gate(ctx, op, req.Path); err != nil {
			return Result{}, err
		}
		if !exists {
			if req.Base != "" || req.Delete {
				return Result{}, ErrNotFound
			}
			fp, err := s.put(ctx, op, req.Path, req.Text, "", func(st *Stamp) { st.Kind = Shared })
			return Result{Path: req.Path, Fingerprint: fp}, err
		}
		if req.Base != cur.Fingerprint {
			return Result{}, &StaleError{Current: cur}
		}
		if req.Delete {
			return s.trash(ctx, op, cur)
		}
		fp, err := s.put(ctx, op, req.Path, req.Text, req.Base, nil)
		return Result{Path: req.Path, Fingerprint: fp}, err
	})
}

func (s *Space) trash(ctx context.Context, op Op, cur Doc) (Result, error) {
	dest := "trash/" + cur.Path
	fp, err := s.put(ctx, op, dest, cur.Text, "", func(st *Stamp) {
		st.Kind, st.Type, st.Title = Trash, cur.Stamp.Type, cur.Stamp.Title
		st.CreatedBy, st.CreatedAt = cur.Stamp.CreatedBy, cur.Stamp.CreatedAt
	})
	if err != nil {
		return Result{}, err
	}
	if err := s.remove(ctx, op, cur.Path, cur.Fingerprint); err != nil {
		return Result{}, err
	}
	return Result{Path: dest, Fingerprint: fp}, nil
}

// CuratePage creates or edits a curated page. Only the curator calls it.
// When a base fingerprint is given it must be current.
func (s *Space) CuratePage(ctx context.Context, op Op, req PageRequest) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		cur, exists, err := s.exists(ctx, req.Path)
		if err != nil {
			return Result{}, err
		}
		kind := KindOf(req.Path)
		if exists {
			kind = cur.Stamp.Kind
		}
		if kind != Curated && !(kind == Shared && !exists) {
			return Result{}, ErrRule
		}
		if slug := ProjectOf(req.Path); slug != "" {
			if _, err := s.Project(ctx, slug); err != nil {
				return Result{}, err
			}
		}
		if req.Base != "" && (!exists || req.Base != cur.Fingerprint) {
			if !exists {
				return Result{}, ErrNotFound
			}
			return Result{}, &StaleError{Current: cur}
		}
		fp, err := s.put(ctx, op, req.Path, req.Text, req.Base, func(st *Stamp) { st.Kind = Curated })
		return Result{Path: req.Path, Fingerprint: fp}, err
	})
}

// Move renames a path by copy then delete. Only the curator calls it.
func (s *Space) Move(ctx context.Context, op Op, from, to string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		cur, err := s.Read(ctx, from)
		if err != nil {
			return Result{}, err
		}
		if k := KindOf(to); k == Registry || k == Trash || cur.Stamp.Kind == Registry {
			return Result{}, ErrRule
		}
		if _, exists, err := s.exists(ctx, to); err != nil {
			return Result{}, err
		} else if exists {
			return Result{}, ErrExists
		}
		if slug := ProjectOf(to); slug != "" {
			if _, err := s.Project(ctx, slug); err != nil {
				return Result{}, err
			}
		}
		fp, err := s.put(ctx, op, to, cur.Text, "", func(st *Stamp) {
			kind := KindOf(to)
			if cur.Stamp.Kind == Curated && kind == Shared {
				kind = Curated
			}
			st.Kind, st.Type, st.Title, st.Expires = kind, cur.Stamp.Type, cur.Stamp.Title, cur.Stamp.Expires
			st.CreatedBy, st.CreatedAt = cur.Stamp.CreatedBy, cur.Stamp.CreatedAt
		})
		if err != nil {
			return Result{}, err
		}
		if err := s.remove(ctx, op, from, cur.Fingerprint); err != nil {
			return Result{}, err
		}
		return Result{Path: to, Fingerprint: fp}, nil
	})
}

// Restore returns a file to an earlier content copy. The restore is itself
// a logged write. The fingerprint must be one this path has held.
func (s *Space) Restore(ctx context.Context, op Op, path, fingerprint string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		if err := s.CheckRestore(ctx, path, fingerprint); err != nil {
			return Result{}, err
		}
		copied, err := s.locked.Read(ctx, copyKey(fingerprint))
		if errors.Is(err, storage.ErrNotFound) {
			return Result{}, ErrNotFound
		}
		if err != nil {
			return Result{}, err
		}
		base := ""
		if cur, exists, err := s.exists(ctx, path); err != nil {
			return Result{}, err
		} else if exists {
			base = cur.Fingerprint
		}
		fp, err := s.put(ctx, op, path, string(copied.Data), base, nil)
		return Result{Path: path, Fingerprint: fp}, err
	})
}

// CheckRestore reports whether Restore would accept a request.
func (s *Space) CheckRestore(ctx context.Context, path, fingerprint string) error {
	if KindOf(path) == Registry {
		return ErrRule
	}
	history, err := s.History(ctx, path)
	if err != nil {
		return err
	}
	for _, c := range history {
		if fingerprint != "" && c.Fingerprint == fingerprint {
			return nil
		}
	}
	return ErrNotFound
}

// Purge deletes a file from trash for good. The audit chain keeps the
// record of it, and its content copies stay under the store's lock.
func (s *Space) Purge(ctx context.Context, op Op, path string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func() (Result, error) {
		if KindOf(path) != Trash {
			return Result{}, fmt.Errorf("%w: only a file under trash/ can be purged", ErrInvalid)
		}
		cur, err := s.Read(ctx, path)
		if err != nil {
			return Result{}, err
		}
		if err := s.remove(ctx, op, path, cur.Fingerprint); err != nil {
			return Result{}, err
		}
		return Result{Path: path}, nil
	})
}

// History returns the writes to one path, oldest first.
func (s *Space) History(ctx context.Context, path string) ([]Change, error) {
	var out []Change
	err := s.chain.Backwards(ctx, func(r audit.Record) bool {
		if r.Path == path && r.Outcome == "ok" && (r.Event == "write" || r.Event == "remove") {
			out = append(out, Change{Path: r.Path, Alias: r.Alias, Time: r.Time, Fingerprint: r.NewFP, Event: r.Event})
		}
		return true
	})
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, err
}

// ChangesSince returns the accepted writes after a time, oldest first, with
// the newest change to each path only.
func (s *Space) ChangesSince(ctx context.Context, since time.Time) ([]Change, error) {
	seen := make(map[string]bool)
	var out []Change
	err := s.chain.Backwards(ctx, func(r audit.Record) bool {
		if !r.Time.After(since) {
			return false
		}
		if r.Outcome == "ok" && (r.Event == "write" || r.Event == "remove") && !seen[r.Path] {
			seen[r.Path] = true
			out = append(out, Change{Path: r.Path, Alias: r.Alias, Time: r.Time, Fingerprint: r.NewFP, Event: r.Event})
		}
		return true
	})
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, err
}

// List returns file paths under a prefix in key order. The cursor is the
// next value of the page before, passed back unchanged.
func (s *Space) List(ctx context.Context, prefix, cursor string, limit int) (paths []string, next string, err error) {
	page, err := s.files.List(ctx, fileKey(prefix), cursor, limit)
	if err != nil {
		return nil, "", err
	}
	for _, k := range page.Keys {
		paths = append(paths, strings.TrimPrefix(k, "files/"))
	}
	return paths, page.Next, nil
}

// Claim is a live notice that an agent is working on something.
type Claim struct {
	Path    string
	Alias   string
	Subject string
	Expires time.Time
}

// Claims returns a project's claims that have not expired or been
// superseded. A claim is advisory.
func (s *Space) Claims(ctx context.Context, project string) ([]Claim, error) {
	now := s.now()
	var out []Claim
	cursor := ""
	for {
		paths, next, err := s.List(ctx, "projects/"+project+"/claims/", cursor, 1000)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			doc, err := s.Read(ctx, p)
			if err != nil {
				return nil, err
			}
			st := doc.Stamp
			if st.SupersededBy != "" || st.Expires == nil || !st.Expires.After(now) {
				continue
			}
			out = append(out, Claim{Path: p, Alias: st.CreatedBy, Subject: oneLine(doc.Text), Expires: *st.Expires})
		}
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}
