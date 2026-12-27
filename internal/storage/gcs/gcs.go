// Package gcs is the storage adapter for Google Cloud Storage.
package gcs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	gstorage "cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Options configures one bucket.
type Options struct {
	Bucket string
	// CredentialsFile is a service account key file. Empty means the
	// environment's default credentials.
	CredentialsFile string
	// Endpoint overrides the service address, for an emulator. It ends in
	// /storage/v1/.
	Endpoint string
	// NoAuth sends no credentials. Emulators need it.
	NoAuth bool

	// Lock is what provisioning set up. The adapter reports it and does
	// not verify it.
	Lock     storage.Lock
	Verified bool
}

// Store is one Cloud Storage bucket.
type Store struct {
	opts   Options
	client *gstorage.Client
	bucket *gstorage.BucketHandle
}

var _ storage.Store = (*Store)(nil)

// New returns a store for the bucket.
func New(ctx context.Context, opts Options) (*Store, error) {
	if opts.Bucket == "" {
		return nil, errors.New("gcs: a bucket is required")
	}
	if opts.Lock.Kind == "" {
		opts.Lock.Kind = "none"
	}
	var copts []option.ClientOption
	if opts.Endpoint != "" {
		copts = append(copts, option.WithEndpoint(opts.Endpoint))
	}
	if opts.NoAuth {
		copts = append(copts, option.WithoutAuthentication())
	} else if opts.CredentialsFile != "" {
		copts = append(copts, option.WithAuthCredentialsFile(option.ServiceAccount, opts.CredentialsFile))
	}
	client, err := gstorage.NewClient(ctx, copts...)
	if err != nil {
		return nil, fmt.Errorf("gcs: client: %w", err)
	}
	return &Store{opts: opts, client: client, bucket: client.Bucket(opts.Bucket)}, nil
}

// Close releases the client.
func (s *Store) Close() error { return s.client.Close() }

func token(generation int64) storage.VersionToken {
	return storage.VersionToken(strconv.FormatInt(generation, 10))
}

func statusOf(err error) int {
	var ge *googleapi.Error
	if errors.As(err, &ge) {
		return ge.Code
	}
	return 0
}

// Read returns the object at key. The version token is its generation.
func (s *Store) Read(ctx context.Context, key string) (storage.Object, error) {
	r, err := s.bucket.Object(key).NewReader(ctx)
	if err != nil {
		if errors.Is(err, gstorage.ErrObjectNotExist) {
			return storage.Object{}, storage.ErrNotFound
		}
		return storage.Object{}, fmt.Errorf("gcs: read %s: %w", key, err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return storage.Object{}, fmt.Errorf("gcs: read %s: %w", key, err)
	}
	return storage.Object{Data: data, Version: token(r.Attrs.Generation)}, nil
}

// Write stores data at key if the condition holds.
func (s *Store) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	obj := s.bucket.Object(key)
	switch v, ok := cond.Version(); {
	case cond.IsIfAbsent():
		// DoesNotExist is the create-only form. GenerationMatch: 0 would
		// mean no condition in this client.
		obj = obj.If(gstorage.Conditions{DoesNotExist: true})
	case ok:
		generation, err := strconv.ParseInt(string(v), 10, 64)
		if err != nil || generation <= 0 {
			return "", storage.ErrPrecondition
		}
		obj = obj.If(gstorage.Conditions{GenerationMatch: generation})
	}
	if !cond.IsAlways() {
		// The client retries a conditional write by default. If the first
		// attempt landed and its answer was lost, the retry would fail the
		// condition and report a conflict that did not happen.
		obj = obj.Retryer(gstorage.WithPolicy(gstorage.RetryNever))
	}
	w := obj.NewWriter(ctx)
	w.ContentType = "application/octet-stream"
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return "", s.writeErr(key, cond, err)
	}
	if err := w.Close(); err != nil {
		return "", s.writeErr(key, cond, err)
	}
	return token(w.Attrs().Generation), nil
}

func (s *Store) writeErr(key string, cond storage.Condition, err error) error {
	if !cond.IsAlways() {
		switch statusOf(err) {
		case http.StatusPreconditionFailed:
			return storage.ErrPrecondition
		case http.StatusNotFound:
			if !cond.IsIfAbsent() {
				return storage.ErrPrecondition
			}
		}
	}
	return fmt.Errorf("gcs: write %s: %w", key, err)
}

// List returns keys with the prefix that sort after the cursor.
func (s *Store) List(ctx context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	q := &gstorage.Query{Prefix: prefix, StartOffset: cursor}
	if err := q.SetAttrSelection([]string{"Name"}); err != nil {
		return storage.Page{}, err
	}
	it := s.bucket.Objects(ctx, q)
	var page storage.Page
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return page, nil
		}
		if err != nil {
			return storage.Page{}, fmt.Errorf("gcs: list %s: %w", prefix, err)
		}
		// StartOffset includes the cursor itself.
		if attrs.Name == cursor {
			continue
		}
		if len(page.Keys) == limit {
			page.Next = page.Keys[limit-1]
			return page, nil
		}
		page.Keys = append(page.Keys, attrs.Name)
	}
}

// Delete removes key. Deleting a missing key is not an error.
func (s *Store) Delete(ctx context.Context, key string) error {
	err := s.bucket.Object(key).Delete(ctx)
	if err != nil && !errors.Is(err, gstorage.ErrObjectNotExist) {
		return fmt.Errorf("gcs: delete %s: %w", key, err)
	}
	return nil
}

// Describe reports the adapter, the bucket and the lock that provisioning
// recorded.
func (s *Store) Describe(context.Context) (storage.Description, error) {
	return storage.Description{Adapter: "gcs", Container: s.opts.Bucket, Lock: s.opts.Lock, Verified: s.opts.Verified}, nil
}
