package bpftime

import (
	"bytes"
	"encoding/binary"
	"testing"

	bpftimego "github.com/tylerflint/bpftime-go"
)

// TestInterfaceCompliance verifies that all types implement their interfaces.
func TestInterfaceCompliance(t *testing.T) {
	// These compile-time checks are at the bottom of each file,
	// but we verify them here as well for documentation.
	var _ bpftimego.Backend = (*BpftimeBackend)(nil)
	var _ bpftimego.Map = (*bpftimeMap)(nil)
	var _ bpftimego.Program = (*bpftimeProgram)(nil)
	var _ bpftimego.Link = (*bpftimeLink)(nil)
	var _ bpftimego.RingBufReader = (*bpftimeRingBufReader)(nil)
}

// TestMarshalValue tests the value marshaling functions.
func TestMarshalValue(t *testing.T) {
	tests := []struct {
		name     string
		value    interface{}
		size     uint32
		expected []byte
		wantErr  bool
	}{
		{
			name:     "uint32",
			value:    uint32(42),
			size:     4,
			expected: []byte{42, 0, 0, 0},
			wantErr:  false,
		},
		{
			name:     "uint64",
			value:    uint64(0x123456789ABCDEF0),
			size:     8,
			expected: []byte{0xF0, 0xDE, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12},
			wantErr:  false,
		},
		{
			name:     "byte slice",
			value:    []byte{1, 2, 3, 4},
			size:     4,
			expected: []byte{1, 2, 3, 4},
			wantErr:  false,
		},
		{
			name:     "byte slice wrong size",
			value:    []byte{1, 2, 3},
			size:     4,
			expected: nil,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := marshalValue(tt.value, tt.size)
			if (err != nil) != tt.wantErr {
				t.Errorf("marshalValue() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && !bytes.Equal(result, tt.expected) {
				t.Errorf("marshalValue() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestUnmarshalValue tests the value unmarshaling functions.
func TestUnmarshalValue(t *testing.T) {
	t.Run("uint32", func(t *testing.T) {
		var out uint32
		data := []byte{42, 0, 0, 0}
		if err := unmarshalValue(data, &out); err != nil {
			t.Errorf("unmarshalValue() error = %v", err)
			return
		}
		if out != 42 {
			t.Errorf("unmarshalValue() = %v, want %v", out, 42)
		}
	})

	t.Run("uint64", func(t *testing.T) {
		var out uint64
		data := []byte{0xF0, 0xDE, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12}
		if err := unmarshalValue(data, &out); err != nil {
			t.Errorf("unmarshalValue() error = %v", err)
			return
		}
		if out != 0x123456789ABCDEF0 {
			t.Errorf("unmarshalValue() = %x, want %x", out, 0x123456789ABCDEF0)
		}
	})

	t.Run("byte slice pointer", func(t *testing.T) {
		var out []byte
		data := []byte{1, 2, 3, 4}
		if err := unmarshalValue(data, &out); err != nil {
			t.Errorf("unmarshalValue() error = %v", err)
			return
		}
		if !bytes.Equal(out, data) {
			t.Errorf("unmarshalValue() = %v, want %v", out, data)
		}
	})
}

// TestItoa tests the integer to string conversion.
func TestItoa(t *testing.T) {
	tests := []struct {
		input    int
		expected string
	}{
		{0, "0"},
		{1, "1"},
		{42, "42"},
		{-1, "-1"},
		{-42, "-42"},
		{12345, "12345"},
		{-12345, "-12345"},
	}

	for _, tt := range tests {
		result := itoa(tt.input)
		if result != tt.expected {
			t.Errorf("itoa(%d) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

// TestShmModeConstants verifies ShmMode constant values.
func TestShmModeConstants(t *testing.T) {
	// Verify the constants match expected values
	if ShmRemoveAndCreate != 0 {
		t.Errorf("ShmRemoveAndCreate = %d, want 0", ShmRemoveAndCreate)
	}
	if ShmOpenOnly != 1 {
		t.Errorf("ShmOpenOnly = %d, want 1", ShmOpenOnly)
	}
	if ShmNoCreate != 2 {
		t.Errorf("ShmNoCreate = %d, want 2", ShmNoCreate)
	}
	if ShmCreateOrOpen != 3 {
		t.Errorf("ShmCreateOrOpen = %d, want 3", ShmCreateOrOpen)
	}
}

// TestCgoErrorType tests the CGO error type.
func TestCgoErrorType(t *testing.T) {
	err := cgoError("test_function", -1)

	expected := "test_function failed with code -1"
	if err.Error() != expected {
		t.Errorf("cgoError.Error() = %q, want %q", err.Error(), expected)
	}
}

// TestMapUpdateFlagsConversion tests that our flags match the expected values.
func TestMapUpdateFlagsConversion(t *testing.T) {
	if bpftimego.BPF_ANY != 0 {
		t.Errorf("BPF_ANY = %d, want 0", bpftimego.BPF_ANY)
	}
	if bpftimego.BPF_NOEXIST != 1 {
		t.Errorf("BPF_NOEXIST = %d, want 1", bpftimego.BPF_NOEXIST)
	}
	if bpftimego.BPF_EXIST != 2 {
		t.Errorf("BPF_EXIST = %d, want 2", bpftimego.BPF_EXIST)
	}
}

// TestEbpfInstSize verifies the eBPF instruction size is correct.
func TestEbpfInstSize(t *testing.T) {
	// eBPF instructions are 8 bytes each
	type ebpfInst struct {
		Code uint8
		Regs uint8
		Off  int16
		Imm  int32
	}

	size := binary.Size(ebpfInst{})
	if size != 8 {
		t.Errorf("eBPF instruction size = %d, want 8", size)
	}
}

// TestReaderRegistry tests the ring buffer reader registry.
func TestReaderRegistry(t *testing.T) {
	r := &bpftimeRingBufReader{
		fd: 42,
	}

	// Register
	id := registerReader(r)
	if id == 0 {
		t.Error("registerReader returned 0")
	}

	// Get
	got := getReader(id)
	if got != r {
		t.Error("getReader returned wrong reader")
	}

	// Get non-existent
	got = getReader(99999)
	if got != nil {
		t.Error("getReader should return nil for non-existent ID")
	}

	// Unregister
	unregisterReader(id)
	got = getReader(id)
	if got != nil {
		t.Error("getReader should return nil after unregister")
	}
}
