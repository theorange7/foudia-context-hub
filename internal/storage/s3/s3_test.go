package s3_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/conformance"
	"github.com/theorange7/foudia-context-hub/internal/storage/s3"
)

// run executes the conformance suite against the bucket that the
// environment variables with the given prefix describe. It skips when they
// are not set, so the default test run needs no network.
func run(t *testing.T, prefix, adapter string) {
	bucket := os.Getenv(prefix + "BUCKET")
	if bucket == "" {
		t.Skipf("%sBUCKET is not set", prefix)
	}
	region := os.Getenv(prefix + "REGION")
	if region == "" {
		region = "auto"
	}
	store, err := s3.New(s3.Options{
		Adapter:              adapter,
		Bucket:               bucket,
		Region:               region,
		Endpoint:             os.Getenv(prefix + "ENDPOINT"),
		PathStyle:            os.Getenv(prefix+"PATH_STYLE") == "1",
		ChecksumWhenRequired: os.Getenv(prefix+"CHECKSUM_WHEN_REQUIRED") == "1",
		AccessKeyID:          os.Getenv(prefix + "ACCESS_KEY_ID"),
		SecretAccessKey:      os.Getenv(prefix + "SECRET_ACCESS_KEY"),
	})
	if err != nil {
		t.Fatal(err)
	}
	conformance.Run(t, store)
}

// An S3-compatible emulator. A pass here does not make the adapter verified.
func TestConformanceEmulator(t *testing.T) { run(t, "HUB_TEST_S3EMU_", "s3") }

// Live Amazon S3.
func TestConformanceLiveS3(t *testing.T) { run(t, "HUB_TEST_S3_", "s3") }

// Live Cloudflare R2.
func TestConformanceLiveR2(t *testing.T) { run(t, "HUB_TEST_R2_", "r2") }

// The in-process fake keeps the S3 adapter under test in every run. A pass
// here does not make the adapter verified.
func TestConformanceFake(t *testing.T) {
	cloud := fakecloud.New(t)
	id, secret := cloud.AddBucket("demo", "audit/")
	store, err := s3.New(s3.Options{Adapter: "r2", Bucket: "demo", Region: "auto", Endpoint: cloud.URL, PathStyle: true, AccessKeyID: id, SecretAccessKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	conformance.Run(t, store)
}

func TestListRefusesAForeignCursor(t *testing.T) {
	cloud := fakecloud.New(t)
	id, secret := cloud.AddBucket("demo")
	store, err := s3.New(s3.Options{Adapter: "r2", Bucket: "demo", Region: "auto", Endpoint: cloud.URL, PathStyle: true, AccessKeyID: id, SecretAccessKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.List(context.Background(), "a/", "not a cursor", 10); !errors.Is(err, storage.ErrCursor) {
		t.Fatalf("err = %v, want ErrCursor", err)
	}
}
