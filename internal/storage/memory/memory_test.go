package memory_test

import (
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/storage/conformance"
	"github.com/theorange7/foudia-context-hub/internal/storage/memory"
)

func TestConformance(t *testing.T) {
	conformance.Run(t, memory.New("test"))
}
