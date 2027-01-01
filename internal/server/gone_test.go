package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// strict refuses a call whose context has ended, as a network store does. It
// runs landed after a write to a file.
type strict struct {
	storage.Store
	landed func()
	// down fails every write to a key that starts with it.
	down string
}

func (s *strict) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.down != "" && strings.HasPrefix(key, s.down) {
		return "", errors.New("connection reset")
	}
	v, err := s.Store.Write(ctx, key, data, cond)
	if s.landed != nil && strings.HasPrefix(key, "files/") {
		s.landed()
	}
	return v, err
}

// A write that landed is noted on its session although its caller has gone,
// and nobody is told that the store failed.
func TestACallerThatIsGoneStillHasItsWriteNoted(t *testing.T) {
	ctx := context.Background()
	instance, home, alerts := &strict{Store: memory.New("instance")}, &strict{Store: memory.New("home")}, &alert.Recorder{}
	registry := identity.NewRegistry(instance, nil)
	h, err := New(ctx, Options{Identity: registry, Instance: instance, Spaces: map[string]storage.Store{"home": home}, Alerts: alerts})
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := registry.Enrol(ctx, identity.EnrolRequest{Alias: "scribe", Grants: []identity.Grant{{Space: "home", Access: identity.Write}}})
	if err != nil {
		t.Fatal(err)
	}
	newCall := func(tool string) *call {
		return &call{h: h, tool: tool, caller: identity.Caller{CredentialID: cred.ID, Alias: cred.Alias, Curator: cred.Curator}, start: h.opts.Now()}
	}
	in, err := h.checkIn(ctx, newCall("check_in"), CheckInInput{Space: "home", Intent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []func(context.Context) error{
		func(ctx context.Context) error {
			_, err := h.checkpoint(ctx, newCall("checkpoint"), CheckpointInput{Session: in.Session, WriteID: "gone-write-1", Text: "chose bed 3"})
			return err
		},
		func(ctx context.Context) error {
			_, err := h.addEntry(ctx, newCall("add_entry"), AddEntryInput{Session: in.Session, WriteID: "gone-write-2", Type: "note", Text: "pH 6.5"})
			return err
		},
	} {
		caller, cancel := context.WithCancel(ctx)
		home.landed = cancel
		if err := write(caller); err != nil {
			t.Error(err)
		}
		home.landed = nil
	}
	if a := alerts.Alerts(); len(a) != 0 {
		t.Errorf("alerts = %+v, want none", a)
	}

	// The record in the store has them, not only the one in memory.
	again, err := New(ctx, Options{Identity: registry, Instance: instance, Spaces: map[string]storage.Store{"home": home}, Alerts: alerts})
	if err != nil {
		t.Fatal(err)
	}
	s, ok := again.sessions.Touch(ctx, in.Session, cred.ID, "", "")
	if !ok || len(s.Checkpoints) != 1 || len(s.Written) != 2 {
		t.Errorf("session = %+v, %v, want one checkpoint and two files", s, ok)
	}
}

// A checkpoint is sent again because its session record was not saved, or
// because the entry landed and the call then failed. Either way the session
// has it once, in the store too.
func TestARepeatedCheckpointIsSavedOnce(t *testing.T) {
	ctx := context.Background()
	instance, home := &strict{Store: memory.New("instance")}, &strict{Store: memory.New("home")}
	registry := identity.NewRegistry(instance, nil)
	opts := Options{Identity: registry, Instance: instance, Spaces: map[string]storage.Store{"home": home}, Alerts: &alert.Recorder{}}
	h, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := registry.Enrol(ctx, identity.EnrolRequest{Alias: "scribe", Grants: []identity.Grant{{Space: "home", Access: identity.Write}}})
	if err != nil {
		t.Fatal(err)
	}
	newCall := func(tool string) *call {
		return &call{h: h, tool: tool, caller: identity.Caller{CredentialID: cred.ID, Alias: cred.Alias, Curator: cred.Curator}, start: h.opts.Now()}
	}
	in, err := h.checkIn(ctx, newCall("check_in"), CheckInInput{Space: "home", Intent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	try := func(id string) error {
		_, err := h.checkpoint(ctx, newCall("checkpoint"), CheckpointInput{Session: in.Session, WriteID: id, Text: "chose bed 3"})
		return err
	}
	check := func(when string, want int) {
		t.Helper()
		again, err := New(ctx, Options{Identity: registry, Instance: instance, Spaces: map[string]storage.Store{"home": memory.New("other")}, Alerts: &alert.Recorder{}})
		if err != nil {
			t.Fatal(err)
		}
		s, ok := again.sessions.Touch(ctx, in.Session, cred.ID, "", "")
		if !ok || len(s.Checkpoints) != want {
			t.Errorf("%s: the store has %d checkpoints, want %d", when, len(s.Checkpoints), want)
		}
	}
	instance.down = "sessions/"
	if err := try("unsaved-write-1"); err != nil {
		t.Fatal(err)
	}
	instance.down = ""
	check("the session was not saved", 0)
	for range 2 {
		if err := try("unsaved-write-1"); err != nil {
			t.Fatal(err)
		}
		check("sent again", 1)
	}

	home.down = "writes/"
	if err := try("failed-write-1"); err == nil {
		t.Fatal("the call succeeded although its write ID was not stored")
	}
	home.down = ""
	for range 2 {
		if err := try("failed-write-1"); err != nil {
			t.Fatal(err)
		}
		check("sent again after the call failed", 2)
	}
}

// A checkpoint call whose write ID was used before stores nothing, so what it
// says must not show in a session as if it were stored.
func TestARepeatedWriteIDShowsNoOtherText(t *testing.T) {
	ctx := context.Background()
	registry := identity.NewRegistry(memory.New("instance"), nil)
	h, err := New(ctx, Options{Identity: registry, Instance: memory.New("instance"), Spaces: map[string]storage.Store{"home": memory.New("home")}, Alerts: &alert.Recorder{}})
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := registry.Enrol(ctx, identity.EnrolRequest{Alias: "scribe", Grants: []identity.Grant{{Space: "home", Access: identity.Write}}})
	if err != nil {
		t.Fatal(err)
	}
	newCall := func(tool string) *call {
		return &call{h: h, tool: tool, caller: identity.Caller{CredentialID: cred.ID, Alias: cred.Alias, Curator: cred.Curator}, start: h.opts.Now()}
	}
	checkIn := func() string {
		in, err := h.checkIn(ctx, newCall("check_in"), CheckInInput{Space: "home", Intent: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return in.Session
	}
	checkpoint := func(s, id, text string) {
		t.Helper()
		if _, err := h.checkpoint(ctx, newCall("checkpoint"), CheckpointInput{Session: s, WriteID: id, Text: text}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when, handle string, n int) {
		t.Helper()
		s, _ := h.sessions.Touch(ctx, handle, cred.ID, "", "")
		if len(s.Checkpoints) != n {
			t.Errorf("%s: checkpoints = %+v, want %d", when, s.Checkpoints, n)
		}
	}
	first, second := checkIn(), checkIn()
	checkpoint(first, "one-write-id", "what was stored")
	checkpoint(second, "one-write-id", "other text")
	want("a used ID with other text", second, 0)
	if _, err := h.addEntry(ctx, newCall("add_entry"), AddEntryInput{Session: first, WriteID: "note-write-id", Type: "note", Text: "a note"}); err != nil {
		t.Fatal(err)
	}
	checkpoint(first, "note-write-id", "other text")
	checkpoint(first, "note-write-id", "a note")
	want("the ID of a note", first, 1)
}
