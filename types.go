package bpftime

import (
	"github.com/cilium/ebpf"
)

// MapInfo contains metadata about a BPF map.
type MapInfo struct {
	Type       ebpf.MapType
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32
	Name       string
}

// ProgramInfo contains metadata about a BPF program.
type ProgramInfo struct {
	Type ebpf.ProgramType
	Name string
	Tag  string
}

// LinkInfo contains metadata about a BPF link.
type LinkInfo struct {
	Type uint32
	ID   uint32
}

// MapUpdateFlags controls the behavior of map update operations.
type MapUpdateFlags uint64

const (
	// BPF_ANY creates a new element or updates an existing one.
	BPF_ANY MapUpdateFlags = 0
	// BPF_NOEXIST creates a new element only if it doesn't exist.
	BPF_NOEXIST MapUpdateFlags = 1
	// BPF_EXIST updates an existing element only if it exists.
	BPF_EXIST MapUpdateFlags = 2
)

// UprobeOptions configures uprobe attachment.
type UprobeOptions struct {
	// Address is the absolute address to attach to. If set, symbol resolution is skipped.
	Address uint64
	// Offset is the offset from the symbol to attach to.
	Offset uint64
	// PID limits the uprobe to a specific process. 0 means all processes.
	PID int
	// Cookie is a user-defined value passed to the BPF program.
	Cookie uint64
	// RefCtrOffset is the offset of the reference counter semaphore.
	RefCtrOffset uint64
}

// KprobeOptions configures kprobe attachment.
type KprobeOptions struct {
	// Cookie is a user-defined value passed to the BPF program.
	Cookie uint64
	// Offset is the offset from the symbol to attach to.
	Offset uint64
}

// UnsupportedMode controls how a backend handles operations it cannot support.
type UnsupportedMode int

const (
	// UnsupportedError causes unsupported operations to return ErrNotSupported.
	UnsupportedError UnsupportedMode = iota
	// UnsupportedIgnore causes unsupported operations to no-op and return NoopLink.
	UnsupportedIgnore
)

// TracingOptions configures fentry/fexit tracing attachment.
type TracingOptions struct {
	// Cookie is a user-defined value passed to the BPF program.
	Cookie uint64
}

// CgroupOptions configures cgroup BPF program attachment.
type CgroupOptions struct {
	// Path is the path to the cgroupv2 directory.
	Path string
	// Attach is the cgroup attach type.
	Attach ebpf.AttachType
}

// ShmMode specifies how shared memory should be handled.
type ShmMode int

const (
	// ShmRemoveAndCreate removes any existing shared memory and creates new.
	ShmRemoveAndCreate ShmMode = iota
	// ShmOpenOnly opens existing shared memory without creating.
	ShmOpenOnly
)

// MapIterator iterates over entries in a BPF map.
type MapIterator struct {
	m    Map
	key  []byte
	done bool
	err  error
}

// NewMapIterator creates a new iterator for the given map.
func NewMapIterator(m Map) *MapIterator {
	return &MapIterator{m: m}
}

// Next advances the iterator to the next entry.
// Returns true if there is a next entry, false otherwise.
func (it *MapIterator) Next(keyOut, valueOut interface{}) bool {
	if it.done || it.err != nil {
		return false
	}

	var nextKey []byte
	if it.key == nil {
		// First iteration - get the first key
		nextKey, it.err = it.m.NextKey(nil)
	} else {
		nextKey, it.err = it.m.NextKey(it.key)
	}

	if it.err != nil {
		it.done = true
		return false
	}

	if nextKey == nil {
		it.done = true
		return false
	}

	it.key = nextKey

	// Lookup the value for this key
	it.err = it.m.Lookup(it.key, valueOut)
	if it.err != nil {
		return false
	}

	// Copy the key to keyOut
	if kb, ok := keyOut.(*[]byte); ok {
		*kb = make([]byte, len(it.key))
		copy(*kb, it.key)
	}

	return true
}

// Err returns any error that occurred during iteration.
func (it *MapIterator) Err() error {
	return it.err
}

// Record holds data read from a ring buffer.
type Record struct {
	// RawSample contains the raw event data.
	RawSample []byte
	// Remaining is the number of bytes remaining in the buffer after this record.
	Remaining int
}
