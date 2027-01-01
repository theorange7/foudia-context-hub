package s3

import (
	"context"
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
		if puts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusPreconditionFailed)
	}))
	defer srv.Close()
	store, err := New(Options{Endpoint: srv.URL, Region: "auto", Bucket: "b", AccessKeyID: "id", SecretAccessKey: "made-up", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Write(context.Background(), "k", []byte("x"), storage.IfAbsent())
	if err == nil || errors.Is(err, storage.ErrPrecondition) || puts.Load() != 1 {
		t.Errorf("err = %v after %d requests, want a plain failure after one", err, puts.Load())
	}
}
