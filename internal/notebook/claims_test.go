package notebook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// sameClaims checks the claims a space shows against those that a space
// opened afresh reads from the store.
func sameClaims(t *testing.T, step string, store storage.Store, sp *Space, projects ...string) int {
	t.Helper()
	ctx := context.Background()
	fresh, err := Open(ctx, "home", store, nil, sp.now)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, project := range projects {
		got, whole, err := sp.Claims(ctx, project)
		if err != nil || !whole {
			t.Fatalf("%s: claims of %s: whole = %v, %v", step, project, whole, err)
		}
		want, _, err := fresh.Claims(ctx, project)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: claims of %s = %+v, want %+v", step, project, got, want)
		}
		n += len(got)
	}
	return n
}

func TestClaimIndexFollowsEveryWrite(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.space.CreateProject(ctx, f.op("writer"), "shed", "Shed", "Tools"); err != nil {
		t.Fatal(err)
	}
	hour := f.clock.Add(time.Hour)
	add := func(req EntryRequest) string {
		t.Helper()
		req.Project, req.Type = "garden", "claim"
		if req.Text == "" {
			req.Text = "digging"
		}
		res, err := f.space.AddEntry(ctx, f.op("writer"), req)
		if err != nil {
			t.Fatal(err)
		}
		return res.Path
	}
	do := func(res Result, err error) Result {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	check := func(step string, want int) {
		t.Helper()
		if n := sameClaims(t, step, f.store, f.space, "garden", "shed"); n != want {
			t.Errorf("%s: %d claims, want %d", step, n, want)
		}
	}
	check("nothing yet", 0)
	a, b, c := add(EntryRequest{Expires: &hour}), add(EntryRequest{Expires: &hour}), add(EntryRequest{Expires: &hour})
	check("three claims", 3)
	longer := f.clock.Add(3 * time.Hour)
	add(EntryRequest{Supersedes: a, Expires: &longer})
	check("one replaced", 3)
	add(EntryRequest{Supersedes: b})
	check("one released", 2)
	do(f.space.Move(ctx, f.op("curator"), c, "projects/shed/claims/moved.md"))
	check("one moved to another project", 2)
	do(f.space.Move(ctx, f.op("curator"), "projects/shed/claims/moved.md", "projects/shed/notes/moved.md"))
	check("and out of the claims", 1)
	do(f.space.Move(ctx, f.op("curator"), "projects/shed/notes/moved.md", c))
	check("and back", 2)
	fp := Fingerprint("digging")
	trashed := do(f.space.EditPage(ctx, f.op("curator"), PageRequest{Path: c, Base: fp, Delete: true}))
	check("moved to trash", 1)
	do(f.space.Purge(ctx, f.op("curator"), trashed.Path))
	check("purged", 1)
	do(f.space.Restore(ctx, f.op("curator"), c, fp))
	check("restored, with its expiry", 2)
	d := add(EntryRequest{Expires: &hour, Text: strings.Repeat("é", 5000)})
	do(f.space.Restore(ctx, f.op("curator"), d, Fingerprint(strings.Repeat("é", 5000))))
	check("a live one restored", 3)
	f.clock = f.clock.Add(time.Hour)
	check("the first two hours over", 1)

	claims, _, _ := f.space.Claims(ctx, "garden")
	if len(claims) != 1 || claims[0].Alias != "writer" || claims[0].Credential != "cred-writer" {
		t.Errorf("claims = %+v", claims)
	}
}

func TestALongClaimIsCutAndSaysSo(t *testing.T) {
	f := newFixture(t)
	hour := f.clock.Add(time.Hour)
	_, err := f.space.AddEntry(context.Background(), f.op("writer"), EntryRequest{Project: "garden", Type: "claim", Text: "a" + strings.Repeat("é", 5000), Expires: &hour})
	if err != nil {
		t.Fatal(err)
	}
	claims, _, _ := f.space.Claims(context.Background(), "garden")
	if len(claims) != 1 || len(claims[0].Subject) > 600 || !strings.Contains(claims[0].Subject, "read the file") || strings.Contains(claims[0].Subject, "�") {
		t.Errorf("claims = %+v", claims)
	}
}

// A write that fails part way is finished by the next one, and the index
// must follow it there.
func TestClaimIndexAfterAWriteThatWasCutShort(t *testing.T) {
	ctx := context.Background()
	hour := time.Now().UTC().Round(0).Add(time.Hour)
	for _, prefix := range []string{"files/", "meta/"} {
		for _, release := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s release %v", prefix, release), func(t *testing.T) {
				store := &broken{Store: memory.New("home")}
				sp, err := Open(ctx, "home", store, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := sp.CreateProject(ctx, recoveryOp("project"), "garden", "Garden", ""); err != nil {
					t.Fatal(err)
				}
				first, err := sp.AddEntry(ctx, recoveryOp("first"), EntryRequest{Project: "garden", Type: "claim", Text: "x", Expires: &hour})
				if err != nil {
					t.Fatal(err)
				}
				req := EntryRequest{Project: "garden", Type: "claim", Text: "y", Expires: &hour}
				store.prefix = prefix
				if release {
					req.Supersedes, req.Expires = first.Path, nil
					store.prefix = prefix + first.Path
				}
				_, err = sp.AddEntry(ctx, recoveryOp("second"), req)
				if (err == nil) != (release && prefix == "files/") {
					t.Fatalf("err = %v", err)
				}
				store.prefix = ""
				if _, err := sp.EditPage(ctx, recoveryOp("page"), PageRequest{Path: "plan.md", Text: "one"}); err != nil {
					t.Fatal(err)
				}
				sameClaims(t, "after the next write", store, sp, "garden")
			})
		}
	}
}

// oldClaims puts claims in a store as they lie there after a restart. The
// newest is live.
func oldClaims(t *testing.T, store storage.Store, n int, now time.Time) []string {
	t.Helper()
	var paths []string
	for i := range n {
		path := fmt.Sprintf("projects/garden/claims/20260101-%06d.md", i)
		expires := now.Add(-time.Hour)
		if i == n-1 {
			expires = now.Add(time.Hour)
		}
		st, _ := json.Marshal(Stamp{Kind: Entry, Type: "claim", CreatedBy: "past", Expires: &expires})
		for key, data := range map[string][]byte{fileKey(path): []byte("old"), stampKey(path): st} {
			if _, err := store.Write(context.Background(), key, data, storage.Always()); err != nil {
				t.Fatal(err)
			}
		}
		paths = append(paths, path)
	}
	return paths
}

// tally counts the reads of each key and may delay or refuse them.
type tally struct {
	storage.Store
	mu    sync.Mutex
	reads map[string]int
	delay time.Duration
	bad   string
	// once runs a function on the first read of a key.
	once map[string]func()
}

func (s *tally) Read(ctx context.Context, key string) (storage.Object, error) {
	s.mu.Lock()
	s.reads[key]++
	do := s.once[key]
	delete(s.once, key)
	bad := s.bad == key
	s.mu.Unlock()
	if do != nil {
		do()
	}
	time.Sleep(s.delay)
	if bad {
		return storage.Object{}, errors.New("connection reset")
	}
	return s.Store.Read(ctx, key)
}

func (s *tally) stamps() (total, most int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, n := range s.reads {
		if strings.HasPrefix(k, "meta/projects/garden/claims/") {
			total, most = total+n, max(most, n)
		}
	}
	return total, most
}

func (s *tally) open(t *testing.T) *Space {
	t.Helper()
	s.reads = map[string]int{}
	sp, err := Open(context.Background(), "home", s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.CreateProject(context.Background(), slowOp("setup-1"), "garden", "Garden", ""); err != nil {
		t.Fatal(err)
	}
	return sp
}

// A pile takes longer to read than a caller waits. The callers get what is
// known, are told so, and share the one reading.
func TestAPileOfClaimsIsReadOnceBehindTheCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &tally{Store: memory.New("home")}
		oldClaims(t, store, 3200, time.Now())
		sp := store.open(t)
		if n, _ := store.stamps(); n != 0 {
			t.Errorf("the start read %d claims", n)
		}
		store.delay = 100 * time.Millisecond
		gone, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if _, _, err := sp.Claims(gone, "garden"); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				start := time.Now()
				claims, whole, err := sp.Claims(t.Context(), "garden")
				if err != nil || whole || len(claims) != 1 {
					t.Errorf("claims = %+v, whole = %v, %v, want the newest and a warning", claims, whole, err)
				}
				if took := time.Since(start); took > claimWait {
					t.Errorf("a caller waited %v", took)
				}
			})
		}
		wg.Wait()
		// Writes do not wait for the reading.
		start := time.Now()
		if _, err := sp.EditPage(t.Context(), slowOp("a-page"), PageRequest{Path: "plan.md", Text: "one"}); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("a write took %v", took)
		}
		time.Sleep(time.Minute)
		for range 3 {
			if claims, whole, err := sp.Claims(t.Context(), "garden"); err != nil || !whole || len(claims) != 1 {
				t.Errorf("claims = %+v, whole = %v, %v", claims, whole, err)
			}
		}
		if n, most := store.stamps(); n != 3200 || most != 1 {
			t.Errorf("%d reads of stamps, up to %d of one, want each of 3200 once", n, most)
		}
	})
}

// A claim that is released while its old stamp is on the way must not come
// back.
func TestAWriteWinsOverTheReadingOfTheSameClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &tally{Store: memory.New("home")}
		paths := oldClaims(t, store, 3, time.Now())
		sp := store.open(t)
		live := paths[2]
		store.once = map[string]func(){fileKey(live): func() {
			if _, err := sp.AddEntry(t.Context(), slowOp("release"), EntryRequest{Project: "garden", Type: "claim", Text: "done", Supersedes: live}); err != nil {
				t.Error(err)
			}
		}}
		if _, _, err := sp.Claims(t.Context(), "garden"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if claims, whole, err := sp.Claims(t.Context(), "garden"); err != nil || !whole || len(claims) != 0 {
			t.Errorf("claims = %+v, whole = %v, %v, want none", claims, whole, err)
		}
	})
}

func TestAReadingThatFailsGoesOnFromThere(t *testing.T) {
	ctx := context.Background()
	store := &tally{Store: memory.New("home")}
	paths := oldClaims(t, store, 400, time.Now())
	sp := store.open(t)
	store.bad = stampKey(paths[200])
	for range 3 {
		if _, _, err := sp.Claims(ctx, "garden"); err == nil {
			t.Fatal("a claim that could not be read went unsaid")
		}
	}
	store.bad = ""
	claims, whole, err := sp.Claims(ctx, "garden")
	if err != nil || !whole || len(claims) != 1 {
		t.Errorf("claims = %+v, whole = %v, %v", claims, whole, err)
	}
	if n, most := store.stamps(); n > 410 || most > 5 {
		t.Errorf("%d reads of 400 stamps, up to %d of one", n, most)
	}
}

func TestOnlyALiveClaimIsReleasedFreely(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hour := f.clock.Add(time.Hour)
	first, err := f.space.AddEntry(ctx, f.op("writer"), EntryRequest{Project: "garden", Type: "claim", Text: "x", Expires: &hour})
	if err != nil {
		t.Fatal(err)
	}
	made, last := 0, first.Path
	for range 200 {
		op := f.op("writer")
		op.WriteID = fmt.Sprintf("release-%04d", made)
		f.clock = f.clock.Add(-time.Second)
		res, err := f.space.AddEntry(ctx, op, EntryRequest{Project: "garden", Type: "claim", Text: "x", Supersedes: last})
		if errors.Is(err, ErrLimit) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		made, last = made+1, res.Path
	}
	if made > claimBurst+1 {
		t.Errorf("%d releases of releases went through", made)
	}
}
