package notebook

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

const (
	// MaxClaims is how many claims one credential may have standing on one
	// project. Every check-in on the project shows them, so the number bounds
	// what each reader gets. Dozens of sub-agents on one credential, with a
	// claim each, stay under it.
	MaxClaims = 50

	// A credential may make claimBurst claims in a space at once, and one
	// more for each claimEvery that passes. A dead claim stays in the store
	// for good, and the first check-in after a start reads it once, so this
	// bounds how fast that cost grows. It allows 120 claims an hour without
	// end, where the limit on requests alone allows 18,000.
	claimBurst = 60
	claimEvery = 30 * time.Second

	// maxSubject cuts the text of a claim that check-in shows, in bytes. The
	// index holds it in memory, and a claim's file may be MaxText long.
	maxSubject = 500

	// claimWait is how long a call waits for a project's claims to be read
	// after a start. The reading goes on without it.
	claimWait = 5 * time.Second
	// claimCall bounds each claim's reading then, so that a store that hangs
	// does not stop it for ever.
	claimCall = 10 * time.Second
)

// Claim is a live notice that an agent is working on something.
type Claim struct {
	Path string
	// Credential is empty on a claim from before the hub kept it.
	Credential string
	Alias      string
	Subject    string
	Expires    time.Time
}

// claimIndex holds the live claims of one project. The hub deletes no claim,
// so the dead ones pile up in the store, and a check-in must not read them.
// The first use after a start reads each claim once. From then on every
// write that touches a claim keeps the index right.
//
// The space's claimsMu guards it, and is never held during a store call.
type claimIndex struct {
	live map[string]Claim // by path
	// loaded is true once every claim in the store has been read.
	loaded bool
	// loading is closed when the reading under way stops. It is nil when
	// there is none.
	loading chan struct{}
	// err is why the last reading stopped early. The next one goes on from
	// where it was.
	err error
	// written has the paths that a write changed before the reading was
	// done. What was read about them may be old.
	written map[string]bool

	// Only the reading under way uses these two.
	listed bool
	unread []string
}

func claimDir(project string) string { return "projects/" + project + "/claims/" }

// put takes in what a claim's stamp says. The caller holds claimsMu.
func (x *claimIndex) put(path string, st Stamp, text string) {
	if st.SupersededBy != "" || st.Expires == nil {
		delete(x.live, path)
		return
	}
	x.live[path] = Claim{Path: path, Credential: st.Credential, Alias: st.CreatedBy, Subject: subject(text), Expires: *st.Expires}
}

// expire drops the claims that have run out. The caller holds claimsMu.
func (x *claimIndex) expire(now time.Time) {
	for path, c := range x.live {
		if !c.Expires.After(now) {
			delete(x.live, path)
		}
	}
}

func subject(text string) string {
	text = oneLine(text)
	if len(text) <= maxSubject {
		return text
	}
	return strings.ToValidUTF8(text[:maxSubject], "") + " ... (cut here, read the file for the rest)"
}

// noteClaim keeps the index in step with a stamp that was just saved. An
// empty stamp means that the file is gone.
func (s *Space) noteClaim(path string, st Stamp, text string) {
	project := ProjectOf(path)
	if !strings.HasPrefix(path, claimDir(project)) {
		return
	}
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	x := s.claims[project]
	if x == nil {
		// The project's claims are still to be read, and this one with them.
		return
	}
	if !x.loaded {
		x.written[path] = true
	}
	x.put(path, st, text)
}

// loadClaims reads a project's claims if that has not been done since the
// start, and reports whether the index has them all. All callers share one
// reading, which outlives them.
func (s *Space) loadClaims(ctx context.Context, project string) (bool, error) {
	s.claimsMu.Lock()
	x := s.claims[project]
	if x == nil {
		x = &claimIndex{live: map[string]Claim{}, written: map[string]bool{}}
		s.claims[project] = x
	}
	if x.loaded {
		s.claimsMu.Unlock()
		return true, nil
	}
	if x.loading == nil {
		x.loading = make(chan struct{})
		go s.runClaimReader(context.WithoutCancel(ctx), project, x)
	}
	loading := x.loading
	s.claimsMu.Unlock()

	wait := time.NewTimer(claimWait)
	defer wait.Stop()
	select {
	case <-loading:
	case <-wait.C:
		return false, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	return x.loaded, x.err
}

func (s *Space) runClaimReader(ctx context.Context, project string, x *claimIndex) {
	err := s.readClaims(ctx, project, x)
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	x.err = err
	if err == nil {
		x.loaded, x.written = true, nil
	}
	close(x.loading)
	x.loading = nil
}

func (s *Space) readClaims(ctx context.Context, project string, x *claimIndex) error {
	if !x.listed {
		var paths []string
		cursor := ""
		for {
			page, next, err := s.listClaims(ctx, project, cursor)
			if err != nil {
				return err
			}
			paths = append(paths, page...)
			if next == "" {
				break
			}
			cursor = next
		}
		x.unread, x.listed = paths, true
	}
	// A claim's name starts with the time it was made, so the end of the
	// list has the newest, which are the likeliest to be live.
	for len(x.unread) > 0 {
		rest := len(x.unread) - min(storeReaders, len(x.unread))
		batch := x.unread[rest:]
		errs := make([]error, len(batch))
		var wg sync.WaitGroup
		for i, path := range batch {
			wg.Go(func() { errs[i] = s.readClaim(ctx, x, path) })
		}
		wg.Wait()
		var failed []string
		for i, err := range errs {
			if err != nil {
				failed = append(failed, batch[i])
			}
		}
		x.unread = x.unread[:rest]
		if len(failed) > 0 {
			// They go last, so that one bad file does not keep the others
			// from being read.
			x.unread = append(failed, x.unread...)
			return errors.Join(errs...)
		}
	}
	return nil
}

func (s *Space) listClaims(ctx context.Context, project, cursor string) ([]string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, claimCall)
	defer cancel()
	return s.List(ctx, claimDir(project), cursor, 1000)
}

func (s *Space) readClaim(ctx context.Context, x *claimIndex, path string) error {
	ctx, cancel := context.WithTimeout(ctx, claimCall)
	defer cancel()
	st, _, err := s.stamp(ctx, path)
	if err != nil {
		return err
	}
	if st.SupersededBy != "" || st.Expires == nil || !st.Expires.After(s.now()) {
		return nil
	}
	obj, err := s.files.Read(ctx, fileKey(path))
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	if !x.written[path] {
		x.put(path, st, string(obj.Data))
	}
	return nil
}

// Claims returns a project's claims that have not expired or been
// superseded, oldest first. A claim is advisory. Whole is false while the
// claims are still being read after a start, when some may be missing.
func (s *Space) Claims(ctx context.Context, project string) (claims []Claim, whole bool, err error) {
	whole, err = s.loadClaims(ctx, project)
	if err != nil {
		return nil, false, err
	}
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	x := s.claims[project]
	x.expire(s.now())
	for _, c := range x.live {
		claims = append(claims, c)
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].Path < claims[j].Path })
	return claims, whole, nil
}

// readyClaims reads the claims that allowClaim counts, if that has not been
// done since the start. It can be slow, so it comes before the sequencer is
// taken. If it does not finish, allowClaim counts the claims it knows.
func (s *Space) readyClaims(ctx context.Context, project string) {
	s.claimsMu.Lock()
	x := s.claims[project]
	loaded := x != nil && x.loaded
	s.claimsMu.Unlock()
	if loaded || !SlugPattern.MatchString(project) {
		return
	}
	// Only a real project gets an index.
	if _, err := s.Project(ctx, project); err == nil {
		_, _ = s.loadClaims(ctx, project)
	}
}

// allowClaim applies the caps on claims. Earlier is the stamp of the claim
// that the new one supersedes, if any. The caller holds the sequencer.
func (s *Space) allowClaim(op Op, req EntryRequest, earlier Stamp) error {
	now := s.now()
	me := op.Actor.CredentialID
	replaces := earlier.Expires != nil && earlier.Expires.After(now)
	if req.Expires == nil && replaces {
		// A release of a live claim always goes through. A claim has one at
		// most, so the cap on claims bounds the releases too.
		return nil
	}
	if req.Expires != nil {
		standing := s.standingClaims(req.Project, me, now)
		if replaces && earlier.Credential == me {
			standing--
		}
		if standing >= MaxClaims {
			return fmt.Errorf("%w: this credential has %d live claims on the project, which is the most it may have. Release one: add a claim that names it in supersedes and leaves out the expiry. Or wait for one to expire", ErrLimit, MaxClaims)
		}
	}
	if !s.newClaims.Take(me) {
		return fmt.Errorf("%w: this credential made too many claims in a short time. Wait %d seconds and try again, and make fewer claims that stand longer", ErrLimit, int(claimEvery.Seconds()))
	}
	return nil
}

func (s *Space) standingClaims(project, credential string, now time.Time) int {
	s.claimsMu.Lock()
	defer s.claimsMu.Unlock()
	x := s.claims[project]
	if x == nil {
		return 0
	}
	x.expire(now)
	n := 0
	for _, c := range x.live {
		if c.Credential == credential {
			n++
		}
	}
	return n
}
