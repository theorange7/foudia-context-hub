package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

func TestAConditionalWriteIsSentOnce(t *testing.T) {
	var puts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		puts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	store, err := New(Options{ServiceURL: srv.URL, AccountName: "acme", AccountKey: base64.StdEncoding.EncodeToString([]byte("made-up")), Container: "c"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Write(context.Background(), "k", []byte("x"), storage.IfAbsent())
	if err == nil || errors.Is(err, storage.ErrPrecondition) || puts.Load() != 1 {
		t.Errorf("err = %v after %d requests, want a plain failure after one", err, puts.Load())
	}
}
