package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

var errNetwork = errors.New("connection reset")

// flaky wraps a store. When lose is set, the next write lands and its
// answer is lost. When blind is set, reads fail too.
type flaky struct {
	storage.Store
	lose  bool
	blind bool
}

func (f *flaky) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	v, err := f.Store.Write(ctx, key, data, cond)
	if f.lose {
		f.lose = false
		return "", errNetwork
	}
	return v, err
}

func (f *flaky) Read(ctx context.Context, key string) (storage.Object, error) {
	if f.blind {
		return storage.Object{}, errNetwork
	}
	return f.Store.Read(ctx, key)
}

func TestAppendAdoptsARecordWhoseAnswerWasLost(t *testing.T) {
	ctx := context.Background()
	store := &flaky{Store: memory.New("space")}
	chain, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	store.lose = true
	if _, err := chain.Append(ctx, Record{Outcome: "ok"}); err != nil {
		t.Fatalf("the record landed, so append must succeed: %v", err)
	}
	if _, err := chain.Append(ctx, Record{Outcome: "ok"}); err != nil {
		t.Fatalf("the next append: %v", err)
	}
	if n, err := Verify(ctx, store); err != nil || n != 2 {
		t.Fatalf("verify = %d, %v, want 2 records", n, err)
	}
}

func TestAppendRecoversAfterAnOutage(t *testing.T) {
	ctx := context.Background()
	store := &flaky{Store: memory.New("space")}
	chain, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	store.lose, store.blind = true, true
	if _, err := chain.Append(ctx, Record{Outcome: "ok"}); err == nil {
		t.Fatal("append succeeded without knowing whether the record landed")
	}
	store.blind = false
	r, err := chain.Append(ctx, Record{Outcome: "ok"})
	if err != nil {
		t.Fatalf("append after the outage: %v", err)
	}
	if r.Seq != 2 {
		t.Errorf("seq = %d, want 2, after the record that landed", r.Seq)
	}
	if n, err := Verify(ctx, store); err != nil || n != 2 {
		t.Fatalf("verify = %d, %v, want 2 records", n, err)
	}
}

func TestAppendRefusesAnotherWritersRecord(t *testing.T) {
	ctx := context.Background()
	store := memory.New("space")
	one, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := one.Append(ctx, Record{Alias: "one", Outcome: "ok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := two.Append(ctx, Record{Alias: "two", Outcome: "ok"}); err == nil {
		t.Fatal("a second writer's append was accepted over the first writer's record")
	}
}

func TestLastWriteSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	store := memory.New("space")
	chain, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"write", "", "", "write", "", ""} {
		if _, err := chain.Append(ctx, Record{Event: event, Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := Open(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.LastWrite(); got != 4 {
		t.Errorf("last write = %d, want 4", got)
	}
	if got := reopened.Last(); got != 6 {
		t.Errorf("last = %d, want 6", got)
	}
}
