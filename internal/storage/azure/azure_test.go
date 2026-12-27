package azure_test

import (
	"os"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage/azure"
	"github.com/theorange7/foudia-context-hub/internal/storage/conformance"
)

func run(t *testing.T, prefix string) {
	name := os.Getenv(prefix + "CONTAINER")
	if name == "" {
		t.Skipf("%sCONTAINER is not set", prefix)
	}
	store, err := azure.New(azure.Options{
		ServiceURL:  os.Getenv(prefix + "SERVICE_URL"),
		AccountName: os.Getenv(prefix + "ACCOUNT_NAME"),
		AccountKey:  os.Getenv(prefix + "ACCOUNT_KEY"),
		Container:   name,
	})
	if err != nil {
		t.Fatal(err)
	}
	conformance.Run(t, store)
}

// An emulator. A pass here does not make the adapter verified.
func TestConformanceEmulator(t *testing.T) { run(t, "HUB_TEST_AZUREEMU_") }

// Live Azure Blob Storage.
func TestConformanceLive(t *testing.T) { run(t, "HUB_TEST_AZURE_") }
