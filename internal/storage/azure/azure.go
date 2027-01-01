// Package azure is the storage adapter for Azure Blob Storage.
package azure

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Options configures one container.
type Options struct {
	// ServiceURL is the account's blob address, such as
	// https://<account>.blob.core.windows.net/.
	ServiceURL  string
	AccountName string
	AccountKey  string
	Container   string

	// Lock is what provisioning set up. The adapter reports it and does
	// not verify it.
	Lock     storage.Lock
	Verified bool
}

// Store is one blob container.
type Store struct {
	opts      Options
	container *container.Client
}

var _ storage.Store = (*Store)(nil)

// New returns a store for the container. It makes no request.
func New(opts Options) (*Store, error) {
	if opts.ServiceURL == "" || opts.Container == "" {
		return nil, errors.New("azure: a service URL and a container are required")
	}
	if opts.Lock.Kind == "" {
		opts.Lock.Kind = "none"
	}
	cred, err := azblob.NewSharedKeyCredential(opts.AccountName, opts.AccountKey)
	if err != nil {
		return nil, fmt.Errorf("azure: credential: %w", err)
	}
	client, err := azblob.NewClientWithSharedKeyCredential(opts.ServiceURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azure: client: %w", err)
	}
	return &Store{opts: opts, container: client.ServiceClient().NewContainerClient(opts.Container)}, nil
}

func etag(e *azcore.ETag) storage.VersionToken {
	if e == nil {
		return ""
	}
	return storage.VersionToken(*e)
}

// Read returns the blob at key. The version token is its ETag.
func (s *Store) Read(ctx context.Context, key string) (storage.Object, error) {
	resp, err := s.container.NewBlobClient(key).DownloadStream(ctx, nil)
	if err != nil {
		if bloberror.HasCode(err, bloberror.BlobNotFound) {
			return storage.Object{}, storage.ErrNotFound
		}
		return storage.Object{}, fmt.Errorf("azure: read %s: %w", key, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return storage.Object{}, fmt.Errorf("azure: read %s: %w", key, err)
	}
	return storage.Object{Data: data, Version: etag(resp.ETag)}, nil
}

// Write stores data at key if the condition holds.
func (s *Store) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	var opts blockblob.UploadOptions
	switch v, ok := cond.Version(); {
	case cond.IsIfAbsent():
		opts.AccessConditions = &blob.AccessConditions{ModifiedAccessConditions: &blob.ModifiedAccessConditions{IfNoneMatch: to.Ptr(azcore.ETagAny)}}
	case ok:
		opts.AccessConditions = &blob.AccessConditions{ModifiedAccessConditions: &blob.ModifiedAccessConditions{IfMatch: to.Ptr(azcore.ETag(v))}}
	}
	if !cond.IsAlways() {
		// The client retries by default. If the first attempt landed and its
		// answer was lost, the retry would fail the condition and report a
		// conflict that did not happen.
		ctx = policy.WithRetryOptions(ctx, policy.RetryOptions{MaxRetries: -1})
	}
	resp, err := s.container.NewBlockBlobClient(key).Upload(ctx, streaming.NopCloser(bytes.NewReader(data)), &opts)
	if err != nil {
		// A create-only write over an existing blob answers 409 or 412
		// depending on the service version, so the adapter maps both.
		if !cond.IsAlways() && bloberror.HasCode(err, bloberror.BlobAlreadyExists, bloberror.ConditionNotMet, bloberror.BlobNotFound) {
			return "", storage.ErrPrecondition
		}
		return "", fmt.Errorf("azure: write %s: %w", key, err)
	}
	return etag(resp.ETag), nil
}

// List returns keys with the prefix. The cursor is the service's marker.
func (s *Store) List(ctx context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	opts := &container.ListBlobsFlatOptions{Prefix: &prefix, MaxResults: to.Ptr(int32(limit))}
	if cursor != "" {
		opts.Marker = &cursor
	}
	resp, err := s.container.NewListBlobsFlatPager(opts).NextPage(ctx)
	if err != nil {
		return storage.Page{}, fmt.Errorf("azure: list %s: %w", prefix, err)
	}
	var page storage.Page
	if resp.Segment != nil {
		for _, item := range resp.Segment.BlobItems {
			if item.Name != nil {
				page.Keys = append(page.Keys, *item.Name)
			}
		}
	}
	sort.Strings(page.Keys)
	if resp.NextMarker != nil {
		page.Next = *resp.NextMarker
	}
	return page, nil
}

// Delete removes key. Deleting a missing key is not an error.
func (s *Store) Delete(ctx context.Context, key string) error {
	_, err := s.container.NewBlobClient(key).Delete(ctx, nil)
	if err != nil && !bloberror.HasCode(err, bloberror.BlobNotFound) {
		return fmt.Errorf("azure: delete %s: %w", key, err)
	}
	return nil
}

// Describe reports the adapter, the container and the lock that
// provisioning recorded.
func (s *Store) Describe(context.Context) (storage.Description, error) {
	return storage.Description{Adapter: "azure", Container: s.opts.Container, Lock: s.opts.Lock, Verified: s.opts.Verified}, nil
}
