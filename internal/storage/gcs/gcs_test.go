package gcs_test

import (
	"context"
	"os"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage/conformance"
	"github.com/theorange7/foudia-context-hub/internal/storage/gcs"
)

func run(t *testing.T, prefix string) {
	bucket := os.Getenv(prefix + "BUCKET")
	if bucket == "" {
		t.Skipf("%sBUCKET is not set", prefix)
	}
	store, err := gcs.New(context.Background(), gcs.Options{
		Bucket:          bucket,
		Endpoint:        os.Getenv(prefix + "ENDPOINT"),
		NoAuth:          os.Getenv(prefix+"NO_AUTH") == "1",
		CredentialsFile: os.Getenv(prefix + "CREDENTIALS_FILE"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	conformance.Run(t, store)
}

// An emulator. A pass here does not make the adapter verified.
func TestConformanceEmulator(t *testing.T) { run(t, "HUB_TEST_GCSEMU_") }

// Live Google Cloud Storage.
func TestConformanceLive(t *testing.T) { run(t, "HUB_TEST_GCS_") }
