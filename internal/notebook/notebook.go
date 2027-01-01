package notebook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/limit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// MaxText is the largest document the notebook accepts, in bytes.
const MaxText = 100_000

// writeLimit bounds one write, so that a store that hangs does not hold the
// space's sequencer for ever. The slowest write rebuilds the registry, which
// reads every project one by one, and it needs room on a slow store.
const writeLimit = time.Minute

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
	// ErrLimit means the write would pass a cap: on what one credential may
	// make, or on what the registry can hold.
	ErrLimit = errors.New("notebook: over a limit")
)

// StaleError rejects an edit that was not based on the current text. It
// carries the current document so the caller can catch up.
type StaleError struct{ Current Doc }

func (*StaleError) Error() string { return "notebook: stale edit" }

// Actor is who a write is stamped with.
type Actor struct {
	CredentialID string
	Alias        string
	// Device and App go on the audit record and nowhere else.
	Device string
	App    string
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
	Kind Kind `json:"kind"`
	// Was is the kind that a file in trash had before it was deleted.
	Was          Kind       `json:"was,omitempty"`
	Type         string     `json:"type,omitempty"`
	Title        string     `json:"title,omitempty"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	EditedBy     string     `json:"edited_by"`
	EditedAt     time.Time  `json:"edited_at"`
	Fingerprint  string     `json:"fingerprint"`
	SupersededBy string     `json:"superseded_by,omitempty"`
	Expires      *time.Time `json:"expires,omitempty"`
	// Credential is the ID of who made a claim. Agents on two devices can
	// share an alias, and each has its own allowance. No agent sees it.
	Credential string `json:"credential,omitempty"`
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
	// noReturn ends the caller's power to cancel the write under way. It
	// returns an error when the caller has cancelled already. It is nil
	// while an earlier write is being finished.
	noReturn func() error

	// claimsMu guards claims. A holder of mu may take it, and never the
	// other way round.
	claimsMu sync.Mutex
	claims   map[string]*claimIndex // by project
	// newClaims counts the claims each credential makes.
	newClaims *limit.Bucket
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
	s := &Space{
		slug: slug, files: files, locked: locked, chain: chain, now: now,
		claims: map[string]*claimIndex{}, newClaims: limit.NewBucket(claimBurst, claimEvery, now),
	}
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
//
// The caller can cancel the write until its first audit record. From then on it runs
// to its end, bounded by writeLimit alone, so a caller that goes away leaves
// no half of a write behind.
func (s *Space) once(caller context.Context, op Op, fn func(context.Context) (Result, error)) (Result, error) {
	if !writeIDPattern.MatchString(op.WriteID) {
		return Result{}, fmt.Errorf("%w: write_id must be 8 to 128 characters of letters, digits and . _ : -", ErrInvalid)
	}
	if err := caller.Err(); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), writeLimit)
	defer cancel()
	if s.unsettled {
		// This finishes another call's write, so this caller cannot cancel
		// it either.
		if err := s.Reconcile(ctx); err != nil {
			return Result{}, err
		}
	}
	stop := context.AfterFunc(caller, cancel)
	defer stop()
	defer func() { s.noReturn = nil }()
	s.noReturn = sync.OnceValue(func() error {
		if !stop() {
			return caller.Err()
		}
		return nil
	})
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
	res, err := fn(ctx)
	if err != nil {
		return Result{}, err
	}
	if err := s.remember(ctx, op, res); err != nil {
		return Result{}, err
	}
	s.unsettled = false
	return res, nil
}

// hold makes sure that the caller can no longer cancel. It comes right
// before an audit record, which must not stand without the rest of its write.
func (s *Space) hold() error {
	if s.noReturn == nil {
		return nil
	}
	return s.noReturn()
}

// remember keeps an operation's result under its write ID.
func (s *Space) remember(ctx context.Context, op Op, res Result) error {
	data, _ := json.Marshal(res)
	if err := storage.Create(ctx, s.files, writeKey(op), data); err != nil {
		return fmt.Errorf("notebook: record write id: %w", err)
	}
	return nil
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

// commit is kept in the audit record of a write. It holds what the write
// still has to do once the record is in the chain, so that a hub that stops
// part way finishes the write and does not repeat it.
type commit struct {
	WriteID string `json:"write_id"`
	// Result is what the whole operation returns.
	Result Result `json:"result"`
	// Stamp is the file's new stamp, or the last one of a removed file.
	Stamp *Stamp `json:"stamp,omitempty"`
	Then  *rest  `json:"then,omitempty"`
}

// rest is the part of an operation that follows its first file. Each step
// may run again without harm.
type rest struct {
	// Supersede is the earlier entry that the new file replaces.
	Supersede string   `json:"supersede,omitempty"`
	Project   *Project `json:"project,omitempty"`
	// Remove is the path that the new file was moved from.
	Remove string `json:"remove,omitempty"`
	// Registry rebuilds the project registry.
	Registry bool `json:"registry,omitempty"`
}

func encode(c commit) json.RawMessage {
	data, _ := json.Marshal(c)
	return data
}

// write is one file that put lands.
type write struct {
	path, text, base string
	// result is what the operation returns when that is not this file.
	result *Result
	then   *rest
	mutate func(st *Stamp)
}

// put lands one accepted write in the order the design fixes: content
// copy, audit record, file. The audit record is the commit point. What fails
// after it is finished by Reconcile, on the next write or the next start.
func (s *Space) put(ctx context.Context, op Op, w write) (Result, error) {
	if len(w.text) > MaxText {
		return Result{}, fmt.Errorf("%w: text is over %d bytes", ErrInvalid, MaxText)
	}
	fp := Fingerprint(w.text)
	if err := storage.Create(ctx, s.locked, copyKey(fp), []byte(w.text)); err != nil {
		return Result{}, fmt.Errorf("notebook: content copy: %w", err)
	}
	now := s.now().UTC()
	st, existed, err := s.stamp(ctx, w.path)
	if err != nil {
		return Result{}, err
	}
	if !existed {
		st = Stamp{Kind: KindOf(w.path), CreatedBy: op.Actor.Alias, CreatedAt: now}
	}
	st.EditedBy, st.EditedAt, st.Fingerprint = op.Actor.Alias, now, fp
	if w.mutate != nil {
		w.mutate(&st)
	}
	res := Result{Path: w.path, Fingerprint: fp}
	if w.result != nil {
		res = *w.result
	}
	if err := s.hold(); err != nil {
		return Result{}, err
	}
	s.unsettled = true
	if _, err := s.chain.Append(ctx, audit.Record{
		Time:       now,
		Credential: op.Actor.CredentialID,
		Alias:      op.Actor.Alias,
		Device:     op.Actor.Device,
		App:        op.Actor.App,
		Session:    op.Session,
		Tool:       op.Tool,
		Event:      "write",
		Path:       w.path,
		BaseFP:     w.base,
		NewFP:      fp,
		Outcome:    "ok",
		Commit:     encode(commit{WriteID: op.WriteID, Result: res, Stamp: &st, Then: w.then}),
	}); err != nil {
		return Result{}, err
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err = s.files.Write(ctx, fileKey(w.path), []byte(w.text), storage.Always()); err == nil {
			break
		}
	}
	if err != nil {
		return Result{}, fmt.Errorf("notebook: file write: %w", err)
	}
	err = s.saveStamp(ctx, w.path, st)
	// The store can take the stamp and lose the answer. So a claim goes in
	// the index either way: one too many until the next write settles it is
	// better than one that nobody sees.
	s.noteClaim(w.path, st, w.text)
	if err != nil {
		return Result{}, fmt.Errorf("notebook: stamp write: %w", err)
	}
	return res, s.carryOut(ctx, op, w.path, res, w.then)
}

// carryOut does what an operation has left after the file at path landed.
func (s *Space) carryOut(ctx context.Context, op Op, path string, res Result, then *rest) error {
	if then == nil {
		return nil
	}
	if then.Supersede != "" {
		earlier, ok, err := s.stamp(ctx, then.Supersede)
		if err != nil {
			return err
		}
		if ok && earlier.SupersededBy == "" {
			if err := s.supersede(ctx, op, then.Supersede, earlier, path, res); err != nil {
				return err
			}
		}
	}
	if then.Project != nil {
		data, _ := json.Marshal(then.Project)
		if _, err := s.files.Write(ctx, projectKey(then.Project.Slug), data, storage.Always()); err != nil {
			return err
		}
	}
	if then.Remove != "" {
		cur, exists, err := s.exists(ctx, then.Remove)
		if err != nil {
			return err
		}
		if exists {
			if err := s.remove(ctx, op, cur, res); err != nil {
				return err
			}
		}
	}
	if then.Registry {
		projects, err := s.Projects(ctx)
		if err != nil {
			return err
		}
		if _, err := s.put(ctx, op, registryWrite(projects, &res, nil)); err != nil {
			return err
		}
	}
	return nil
}

// supersede marks an entry as replaced by the one at path, with an audit
// record first. The entry keeps its text. Only its stamp changes.
func (s *Space) supersede(ctx context.Context, op Op, old string, st Stamp, path string, res Result) error {
	st.SupersededBy = path
	s.unsettled = true
	if _, err := s.chain.Append(ctx, audit.Record{
		Time: s.now().UTC(), Credential: op.Actor.CredentialID, Alias: op.Actor.Alias, Device: op.Actor.Device, App: op.Actor.App, Session: op.Session,
		Tool: op.Tool, Event: "supersede", Path: old, Detail: path, BaseFP: st.Fingerprint, Outcome: "ok",
		Commit: encode(commit{WriteID: op.WriteID, Result: res, Stamp: &st}),
	}); err != nil {
		return err
	}
	return s.finishSupersede(ctx, old, st)
}

func (s *Space) finishSupersede(ctx context.Context, old string, st Stamp) error {
	if err := s.saveStamp(ctx, old, st); err != nil {
		return err
	}
	s.noteClaim(old, st, "")
	return nil
}

// remove deletes a file and its stamp, with an audit record first.
func (s *Space) remove(ctx context.Context, op Op, cur Doc, res Result) error {
	if err := s.hold(); err != nil {
		return err
	}
	s.unsettled = true
	if _, err := s.chain.Append(ctx, audit.Record{
		Time:       s.now().UTC(),
		Credential: op.Actor.CredentialID,
		Alias:      op.Actor.Alias,
		Device:     op.Actor.Device,
		App:        op.Actor.App,
		Session:    op.Session,
		Tool:       op.Tool,
		Event:      "remove",
		Path:       cur.Path,
		BaseFP:     cur.Fingerprint,
		Outcome:    "ok",
		Commit:     encode(commit{WriteID: op.WriteID, Result: res, Stamp: &cur.Stamp}),
	}); err != nil {
		return err
	}
	return s.finishRemove(ctx, cur.Path)
}

func (s *Space) finishRemove(ctx context.Context, path string) error {
	if err := s.files.Delete(ctx, fileKey(path)); err != nil {
		return err
	}
	if err := s.files.Delete(ctx, stampKey(path)); err != nil {
		return err
	}
	s.noteClaim(path, Stamp{}, "")
	return nil
}

// Reconcile checks the newest record that changed a file against the file
// it names, and finishes an operation that was cut short. No write starts
// until the one before it is whole, so only the newest can be unfinished.
// Records of reads and refusals may follow it.
//
// A record that the store did not confirm is decided first. Its caller was
// told that the write failed, but if the record is on the chain the write
// counts, and its file must follow. If it is not, a record that takes its
// place keeps it from landing behind the next write's back.
func (s *Space) Reconcile(ctx context.Context) error {
	if err := s.chain.Settle(ctx, audit.Record{
		Time: s.now().UTC(), Event: "settle", Detail: "takes the place of a record that was not saved", Outcome: "ok",
	}); err != nil {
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
	// A record from before commits were kept has none. Its file and stamp
	// are finished as far as the record goes.
	var c commit
	if rec.Commit != nil {
		if err := json.Unmarshal(rec.Commit, &c); err != nil {
			return fmt.Errorf("notebook: commit of record %d: %w", last, err)
		}
	}
	op := Op{WriteID: c.WriteID, Actor: Actor{CredentialID: rec.Credential, Alias: rec.Alias, Device: rec.Device, App: rec.App}, Session: rec.Session, Tool: rec.Tool}
	switch rec.Event {
	case "write":
		if err := s.finishWrite(ctx, rec, c.Stamp); err != nil {
			return err
		}
		if err := s.carryOut(ctx, op, rec.Path, c.Result, c.Then); err != nil {
			return err
		}
	case "remove":
		if err := s.finishRemove(ctx, rec.Path); err != nil {
			return err
		}
	case "supersede":
		// A record from before commits were kept does not say what to write.
		if c.Stamp != nil {
			if err := s.finishSupersede(ctx, rec.Path, *c.Stamp); err != nil {
				return err
			}
		}
	}
	if c.WriteID != "" {
		if err := s.remember(ctx, op, c.Result); err != nil && !errors.Is(err, storage.ErrPrecondition) {
			return err
		}
	}
	s.unsettled = false
	return nil
}

func (s *Space) finishWrite(ctx context.Context, rec audit.Record, want *Stamp) error {
	doc, ok, err := s.exists(ctx, rec.Path)
	if err != nil {
		return err
	}
	text := doc.Text
	if !ok || doc.Fingerprint != rec.NewFP {
		copied, err := s.locked.Read(ctx, copyKey(rec.NewFP))
		if err != nil {
			return fmt.Errorf("notebook: reconcile %s: content copy %s: %w", rec.Path, rec.NewFP, err)
		}
		if _, err := s.files.Write(ctx, fileKey(rec.Path), copied.Data, storage.Always()); err != nil {
			return err
		}
		text = string(copied.Data)
	}
	have, existed, err := s.stamp(ctx, rec.Path)
	if err != nil {
		return err
	}
	st := have
	switch {
	case want != nil:
		st = *want
	case !existed || have.Fingerprint != rec.NewFP:
		if !existed {
			st = Stamp{Kind: KindOf(rec.Path), CreatedBy: rec.Alias, CreatedAt: rec.Time}
		}
		st.EditedBy, st.EditedAt, st.Fingerprint = rec.Alias, rec.Time, rec.NewFP
	}
	was, _ := json.Marshal(have)
	if is, _ := json.Marshal(st); !existed || !bytes.Equal(was, is) {
		if err := s.saveStamp(ctx, rec.Path, st); err != nil {
			return err
		}
	}
	s.noteClaim(rec.Path, st, text)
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
	var slugs []string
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
			slugs = append(slugs, slug)
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	// A write waits for this while it holds the space, so the reads go
	// together.
	out := make([]Project, len(slugs))
	if err := together(len(slugs), func(i int) (err error) {
		out[i], err = s.Project(ctx, slugs[i])
		return err
	}); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

// storeReaders is how many objects are read at once when there are many.
const storeReaders = 16

// together calls fn with 0 to n-1, several at once. After an error it starts
// no more, and returns the first.
func together(n int, fn func(i int) error) error {
	errs := make([]error, n)
	turn := make(chan struct{}, storeReaders)
	var failed atomic.Bool
	var wg sync.WaitGroup
	for i := range n {
		turn <- struct{}{}
		if failed.Load() {
			break
		}
		wg.Go(func() {
			defer func() { <-turn }()
			if errs[i] = fn(i); errs[i] != nil {
				failed.Store(true)
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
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

// CreateProject adds a project, its brief and its line in the registry.
func (s *Space) CreateProject(ctx context.Context, op Op, slug, name, summary string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
		name, summary = oneLine(name), oneLine(summary)
		if !SlugPattern.MatchString(slug) || name == "" || len(name) > maxName || len(summary) > maxSummary {
			return Result{}, fmt.Errorf("%w: a project needs a slug, a name of %d characters or fewer and a summary of %d or fewer", ErrInvalid, maxName, maxSummary)
		}
		projects, err := s.Projects(ctx)
		if err != nil {
			return Result{}, err
		}
		if slices.ContainsFunc(projects, func(have Project) bool { return have.Slug == slug }) {
			return Result{}, ErrExists
		}
		p := Project{Slug: slug, Name: name, Summary: summary, State: Active, CreatedBy: op.Actor.Alias, Created: s.now().UTC()}
		// The registry has to list the project, so one that does not fit is
		// refused before any part of it exists.
		if registrySize(append(projects, p)) > MaxText {
			return Result{}, fmt.Errorf("%w: the project list of this space is full, so nothing was created. Use a project that is there, and tell the owner", ErrLimit)
		}
		return s.put(ctx, op, write{
			path: "projects/" + slug + "/brief.md",
			text: "# " + name + "\n\n" + summary + "\n",
			then: &rest{Project: &p, Registry: true},
			mutate: func(st *Stamp) {
				st.Kind = Curated
			},
		})
	})
}

// SetProjectState makes a project active, paused or archived.
func (s *Space) SetProjectState(ctx context.Context, op Op, slug, state string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
		if state != Active && state != Paused && state != Archived {
			return Result{}, fmt.Errorf("%w: state must be active, paused or archived", ErrInvalid)
		}
		p, err := s.Project(ctx, slug)
		if err != nil {
			return Result{}, err
		}
		p.State = state
		projects, err := s.Projects(ctx)
		if err != nil {
			return Result{}, err
		}
		for i := range projects {
			if projects[i].Slug == slug {
				projects[i] = p
			}
		}
		return s.put(ctx, op, registryWrite(projects, nil, &rest{Project: &p}))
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
	if req.Type == "claim" {
		s.readyClaims(ctx, req.Project)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
		dir, ok := EntryDir(req.Project, req.Type)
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
		if req.Project != "" && !SlugPattern.MatchString(req.Project) {
			return Result{}, ErrNotFound
		}
		if err := s.gate(ctx, op, dir+"x.md"); err != nil {
			return Result{}, err
		}

		var then *rest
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
			then = &rest{Supersede: old}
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
		// Check-in shows no claim from the inbox.
		if req.Type == "claim" && req.Project != "" {
			if err := s.allowClaim(op, req, earlier); err != nil {
				return Result{}, err
			}
		}
		return s.put(ctx, op, write{path: path, text: req.Text, then: then, mutate: func(st *Stamp) {
			st.Kind, st.Type, st.Title, st.Expires = Entry, req.Type, oneLine(req.Title), req.Expires
			if req.Type == "claim" {
				st.Credential = op.Actor.CredentialID
			}
		}})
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
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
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
			return s.put(ctx, op, write{path: req.Path, text: req.Text, mutate: func(st *Stamp) { st.Kind = Shared }})
		}
		if req.Base != cur.Fingerprint {
			return Result{}, &StaleError{Current: cur}
		}
		if req.Delete {
			return s.trash(ctx, op, cur)
		}
		return s.put(ctx, op, write{path: req.Path, text: req.Text, base: req.Base})
	})
}

func (s *Space) trash(ctx context.Context, op Op, cur Doc) (Result, error) {
	return s.put(ctx, op, write{
		path: "trash/" + cur.Path, text: cur.Text, then: &rest{Remove: cur.Path},
		mutate: func(st *Stamp) {
			carry(st, cur.Stamp)
			st.Kind, st.Was = Trash, cur.Stamp.Kind
		},
	})
}

// carry copies everything that stays with a document when its path changes.
func carry(st *Stamp, from Stamp) {
	st.Kind, st.Type, st.Title = from.Kind, from.Type, from.Title
	st.CreatedBy, st.CreatedAt = from.CreatedBy, from.CreatedAt
	st.SupersededBy, st.Expires, st.Credential = from.SupersededBy, from.Expires, from.Credential
}

// CuratePage creates or edits a curated page. Only the curator calls it.
// When a base fingerprint is given it must be current.
func (s *Space) CuratePage(ctx context.Context, op Op, req PageRequest) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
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
		return s.put(ctx, op, write{path: req.Path, text: req.Text, base: req.Base, mutate: func(st *Stamp) { st.Kind = Curated }})
	})
}

// Move renames a path by copy then delete. Only the curator calls it.
func (s *Space) Move(ctx context.Context, op Op, from, to string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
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
		return s.put(ctx, op, write{path: to, text: cur.Text, then: &rest{Remove: from}, mutate: func(st *Stamp) {
			kind := KindOf(to)
			if kind == Shared && (cur.Stamp.Kind == Curated || cur.Stamp.Kind == Trash && cur.Stamp.Was == Curated) {
				kind = Curated
			}
			carry(st, cur.Stamp)
			st.Kind = kind
		}})
	})
}

// Restore returns a file to an earlier content copy. The restore is itself
// a logged write. The fingerprint must be one this path has held.
func (s *Space) Restore(ctx context.Context, op Op, path, fingerprint string) (Result, error) {
	// The walk through the history can be long, so it runs before the
	// sequencer is taken. Under it, only what was written since is read.
	before, err := s.past(ctx, path, fingerprint, 0)
	if err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
		if KindOf(path) == Registry {
			return Result{}, ErrRule
		}
		was, err := s.past(ctx, path, fingerprint, before.upTo)
		if err != nil {
			return Result{}, err
		}
		if !was.held && !before.held {
			return Result{}, ErrNotFound
		}
		if !was.seen {
			was = before
		}
		copied, err := s.locked.Read(ctx, copyKey(fingerprint))
		if errors.Is(err, storage.ErrNotFound) {
			return Result{}, ErrNotFound
		}
		if err != nil {
			return Result{}, err
		}
		cur, exists, err := s.exists(ctx, path)
		if err != nil {
			return Result{}, err
		}
		return s.put(ctx, op, write{path: path, text: string(copied.Data), base: cur.Fingerprint, mutate: func(st *Stamp) {
			switch {
			case exists:
			case was.stamp != nil:
				// A deleted file comes back under the rule it had.
				carry(st, *was.stamp)
			case was.curated:
				st.Kind = Curated
			}
		}})
	})
}

// past is what the audit chain knows about one path.
type past struct {
	// upTo is the newest write in the space when the walk began.
	upTo uint64
	// seen is true when the walk met the path, and held when the path had
	// the fingerprint asked for.
	seen, held bool
	// stamp is the one in the path's newest record, if it carries one.
	stamp *Stamp
	// curated is true when the curator's own tool made the newest write.
	curated bool
}

// past walks the writes after a sequence number, newest first.
func (s *Space) past(ctx context.Context, path, fingerprint string, after uint64) (past, error) {
	p := past{upTo: s.chain.LastWrite()}
	wrote := false
	err := s.chain.Writes(ctx, after, func(r audit.Record) bool {
		if r.Path != path || r.Event == "supersede" && r.Commit == nil {
			return true
		}
		if !p.seen {
			p.seen = true
			var c commit
			if r.Commit != nil && json.Unmarshal(r.Commit, &c) == nil {
				p.stamp = c.Stamp
			}
		}
		if r.Event == "write" {
			if !wrote {
				wrote, p.curated = true, r.Tool == "curate_page"
			}
			p.held = p.held || r.NewFP == fingerprint
		}
		return !p.held
	})
	return p, err
}

// CheckRestore reports whether Restore would accept a request.
func (s *Space) CheckRestore(ctx context.Context, path, fingerprint string) error {
	if KindOf(path) == Registry {
		return ErrRule
	}
	p, err := s.past(ctx, path, fingerprint, 0)
	if err != nil {
		return err
	}
	if !p.held {
		return ErrNotFound
	}
	return nil
}

// Purge deletes a file from trash for good. The audit chain keeps the
// record of it, and its content copies stay under the store's lock.
func (s *Space) Purge(ctx context.Context, op Op, path string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.once(ctx, op, func(ctx context.Context) (Result, error) {
		if KindOf(path) != Trash {
			return Result{}, fmt.Errorf("%w: only a file under trash/ can be purged", ErrInvalid)
		}
		cur, err := s.Read(ctx, path)
		if err != nil {
			return Result{}, err
		}
		res := Result{Path: path}
		return res, s.remove(ctx, op, cur, res)
	})
}

// History returns the writes to one path, oldest first.
func (s *Space) History(ctx context.Context, path string) ([]Change, error) {
	var out []Change
	err := s.chain.Writes(ctx, 0, func(r audit.Record) bool {
		if r.Path == path && r.Event != "supersede" {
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
	// Writes are stamped in the order they land, so the first one that is
	// too old ends the walk. A read is stamped when its call began, and can
	// be older than a write before it.
	err := s.chain.Writes(ctx, 0, func(r audit.Record) bool {
		if !r.Time.After(since) {
			return false
		}
		if r.Event != "supersede" && !seen[r.Path] {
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

// List returns file paths under a prefix, each once. The cursor is the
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
