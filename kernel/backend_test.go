package kernel

import (
	"testing"

	"github.com/tylerflint/bpftime-go"
)

func TestKernelBackendImplementsBackend(t *testing.T) {
	var _ bpftime.Backend = (*KernelBackend)(nil)
}

func TestNewKernelBackend(t *testing.T) {
	backend := NewKernelBackend()
	if backend == nil {
		t.Fatal("NewKernelBackend returned nil")
	}
}

func TestKernelBackendClose(t *testing.T) {
	backend := NewKernelBackend()
	err := backend.Close()
	if err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
}
