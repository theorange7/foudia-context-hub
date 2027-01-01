package notebook

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

// broken fails every write to a key with the given prefix.
type broken struct {
	storage.Store
	prefix string
}

func (b *broken) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	if b.prefix != "" && strings.HasPrefix(key, b.prefix) {
		return "", errors.New("connection reset")
	}
	return b.Store.Write(ctx, key, data, cond)
}

func recoveryOp(id string) Op {
	return Op{WriteID: "recovery-" + id, Actor: Actor{CredentialID: "c1", Alias: "writer-one"}}
}

func TestReconcileFinishesAWriteThatLaterRecordsFollow(t *testing.T) {
	for _, prefix := range []string{"files/", "meta/"} {
		t.Run(prefix, func(t *testing.T) {
			ctx := context.Background()
			store := &broken{Store: memory.New("home"), prefix: prefix}
			sp, err := Open(ctx, "home", store, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sp.EditPage(ctx, recoveryOp("page-a"), PageRequest{Path: "plan.md", Text: "one"}); err == nil {
				t.Fatal("the edit succeeded although the store failed")
			}
			// The hub records the failed call after the write's own record.
			if _, err := sp.Chain().Append(ctx, audit.Record{Tool: "edit_page", Outcome: "error"}); err != nil {
				t.Fatal(err)
			}
			store.prefix = ""
			again, err := Open(ctx, "home", store, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := again.Read(ctx, "plan.md")
			if err != nil || doc.Text != "one" {
				t.Fatalf("read = %q, %v, want the committed write", doc.Text, err)
			}
			if doc.Stamp.EditedBy != "writer-one" {
				t.Errorf("stamp = %+v, want the editor's alias", doc.Stamp)
			}
		})
	}
}

func TestTheNextWriteFinishesOneThatWasCutShort(t *testing.T) {
	ctx := context.Background()
	store := &broken{Store: memory.New("home"), prefix: "files/"}
	sp, err := Open(ctx, "home", store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.EditPage(ctx, recoveryOp("page-a"), PageRequest{Path: "plan.md", Text: "one"}); err == nil {
		t.Fatal("the edit succeeded although the store failed")
	}
	store.prefix = ""
	if _, err := sp.EditPage(ctx, recoveryOp("page-b"), PageRequest{Path: "other.md", Text: "two"}); err != nil {
		t.Fatal(err)
	}
	doc, err := sp.Read(ctx, "plan.md")
	if err != nil || doc.Text != "one" {
		t.Fatalf("read = %q, %v, want the committed write", doc.Text, err)
	}
}
