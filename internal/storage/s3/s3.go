// Package s3 is the storage adapter for Amazon S3 and for stores that
// speak its API. Cloudflare R2 is reached through it with its own endpoint.
package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// Options configures one bucket.
type Options struct {
	// Adapter is the name Describe reports: "s3" or "r2".
	Adapter string
	Bucket  string
	// Region is the bucket's region. R2 uses "auto".
	Region string
	// Endpoint overrides the service address. R2 and emulators need it.
	Endpoint string
	// PathStyle puts the bucket in the path. Emulators usually need it.
	PathStyle bool
	// ChecksumWhenRequired stops the SDK from adding its default checksum
	// to every request. Some S3-compatible stores reject that checksum.
	ChecksumWhenRequired bool

	AccessKeyID     string
	SecretAccessKey string

	// Lock is what provisioning set up. The adapter reports it and does
	// not verify it.
	Lock storage.Lock
	// Verified marks an adapter and store pair whose live conformance run
	// has passed.
	Verified bool
}

// Store is one S3 bucket.
type Store struct {
	opts   Options
	client *awss3.Client
}

var _ storage.Store = (*Store)(nil)

// New returns a store for the bucket. It makes no request.
func New(opts Options) (*Store, error) {
	if opts.Bucket == "" || opts.Region == "" {
		return nil, errors.New("s3: a bucket and a region are required")
	}
	if opts.Adapter == "" {
		opts.Adapter = "s3"
	}
	if opts.Lock.Kind == "" {
		opts.Lock.Kind = "none"
	}
	client := awss3.New(awss3.Options{
		Region:      opts.Region,
		Credentials: credentials.NewStaticCredentialsProvider(opts.AccessKeyID, opts.SecretAccessKey, ""),
	}, func(o *awss3.Options) {
		if opts.Endpoint != "" {
			o.BaseEndpoint = aws.String(opts.Endpoint)
		}
		o.UsePathStyle = opts.PathStyle
		if opts.ChecksumWhenRequired {
			o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
			o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
		}
	})
	return &Store{opts: opts, client: client}, nil
}

func statusOf(err error) int {
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func codeOf(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// Read returns the object at key. The version token is its ETag.
func (s *Store) Read(ctx context.Context, key string) (storage.Object, error) {
	out, err := s.client.GetObject(ctx, &awss3.GetObjectInput{Bucket: &s.opts.Bucket, Key: &key})
	if err != nil {
		if statusOf(err) == http.StatusNotFound || codeOf(err) == "NoSuchKey" {
			return storage.Object{}, storage.ErrNotFound
		}
		return storage.Object{}, fmt.Errorf("s3: read %s: %w", key, err)
	}
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		return storage.Object{}, fmt.Errorf("s3: read %s: %w", key, err)
	}
	return storage.Object{Data: data, Version: storage.VersionToken(aws.ToString(out.ETag))}, nil
}

// Write stores data at key if the condition holds.
func (s *Store) Write(ctx context.Context, key string, data []byte, cond storage.Condition) (storage.VersionToken, error) {
	in := &awss3.PutObjectInput{Bucket: &s.opts.Bucket, Key: &key}
	if cond.IsIfAbsent() {
		in.IfNoneMatch = aws.String("*")
	}
	if v, ok := cond.Version(); ok {
		in.IfMatch = aws.String(string(v))
	}
	var call []func(*awss3.Options)
	if !cond.IsAlways() {
		// The client retries by default. If the first attempt landed and its
		// answer was lost, the retry would fail the condition and report a
		// conflict that did not happen.
		call = append(call, func(o *awss3.Options) { o.Retryer = aws.NopRetryer{} })
	}
	for attempt := 0; ; attempt++ {
		in.Body = bytes.NewReader(data)
		out, err := s.client.PutObject(ctx, in, call...)
		if err == nil {
			return storage.VersionToken(aws.ToString(out.ETag)), nil
		}
		status, code := statusOf(err), codeOf(err)
		switch {
		case cond.IsAlways() && code == "ObjectLockedByBucketPolicy":
			return "", storage.ErrLocked
		case cond.IsAlways():
		case status == http.StatusPreconditionFailed:
			return "", storage.ErrPrecondition
		case code == "ObjectLockedByBucketPolicy":
			// R2 checks its bucket lock before the condition, so a locked
			// key that exists answers 409 with this code.
			return "", storage.ErrPrecondition
		case status == http.StatusNotFound && !cond.IsIfAbsent():
			// A write on a version token for a key that is gone.
			return "", storage.ErrPrecondition
		case status == http.StatusConflict && attempt < 5:
			// S3 answers 409 ConditionalRequestConflict when another write
			// to the key is in flight. It asks for a retry.
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 50 * time.Millisecond):
			}
			continue
		}
		return "", fmt.Errorf("s3: write %s: %w", key, err)
	}
}

// List returns keys with the prefix that sort after the cursor.
func (s *Store) List(ctx context.Context, prefix, cursor string, limit int) (storage.Page, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	in := &awss3.ListObjectsV2Input{Bucket: &s.opts.Bucket, Prefix: &prefix, MaxKeys: aws.Int32(int32(limit))}
	if cursor != "" {
		// The store's own token is the only safe way to resume. R2 lists "10"
		// before "1", and resuming after the key "1" returns "10" again.
		in.ContinuationToken = &cursor
	}
	out, err := s.client.ListObjectsV2(ctx, in)
	if err != nil {
		if code := codeOf(err); cursor != "" && (code == "InvalidContinuation" || code == "InvalidArgument") {
			return storage.Page{}, fmt.Errorf("s3: list %s: %w", prefix, storage.ErrCursor)
		}
		return storage.Page{}, fmt.Errorf("s3: list %s: %w", prefix, err)
	}
	var page storage.Page
	for _, o := range out.Contents {
		page.Keys = append(page.Keys, aws.ToString(o.Key))
	}
	sort.Strings(page.Keys)
	if aws.ToBool(out.IsTruncated) {
		page.Next = aws.ToString(out.NextContinuationToken)
		if page.Next == "" {
			return storage.Page{}, fmt.Errorf("s3: list %s: the store has more keys but gave no token to reach them", prefix)
		}
	}
	return page, nil
}

// Delete removes key. Deleting a missing key is not an error.
func (s *Store) Delete(ctx context.Context, key string) error {
	_, err := s.client.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: &s.opts.Bucket, Key: &key})
	if err != nil && statusOf(err) != http.StatusNotFound {
		return fmt.Errorf("s3: delete %s: %w", key, err)
	}
	return nil
}

// Describe reports the adapter, the bucket and the lock that provisioning
// recorded.
func (s *Store) Describe(context.Context) (storage.Description, error) {
	return storage.Description{
		Adapter:   s.opts.Adapter,
		Container: s.opts.Bucket,
		Lock:      s.opts.Lock,
		Verified:  s.opts.Verified,
	}, nil
}
