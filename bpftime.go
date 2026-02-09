// Package bpftime provides a unified interface for BPF operations
// that can be backed by either the kernel or userspace runtimes.
package bpftime

import (
	"time"

	"github.com/cilium/ebpf"
)

// Map represents a BPF map that can store key-value pairs.
type Map interface {
	// Lookup retrieves the value for a key from the map.
	// Returns ErrNotFound if the key doesn't exist.
	Lookup(key, valueOut interface{}) error

	// Update sets or updates a key-value pair in the map.
	// The flags parameter controls update behavior (BPF_ANY, BPF_NOEXIST, BPF_EXIST).
	Update(key, value interface{}, flags MapUpdateFlags) error

	// Put is a convenience method that calls Update with BPF_ANY flags.
	Put(key, value interface{}) error

	// Delete removes a key from the map.
	// Returns ErrNotFound if the key doesn't exist.
	Delete(key interface{}) error

	// Iterate returns an iterator over all entries in the map.
	Iterate() *MapIterator

	// NextKey returns the next key after the given key.
	// If key is nil, returns the first key.
	// Returns nil when there are no more keys.
	NextKey(key interface{}) ([]byte, error)

	// FD returns the file descriptor of the map.
	FD() int

	// Info returns metadata about the map.
	Info() (*MapInfo, error)

	// Close releases resources associated with the map.
	Close() error
}

// Program represents a loaded BPF program.
type Program interface {
	// FD returns the file descriptor of the program.
	FD() int

	// Info returns metadata about the program.
	Info() (*ProgramInfo, error)

	// Close releases resources associated with the program.
	Close() error
}

// Link represents an attachment of a BPF program to a hook point.
type Link interface {
	// Close detaches the program and releases resources.
	Close() error

	// FD returns the file descriptor of the link.
	FD() int

	// Info returns metadata about the link.
	Info() (*LinkInfo, error)
}

// RingBufReader reads records from a BPF ring buffer map.
type RingBufReader interface {
	// Read returns the next record, blocking until data is available.
	Read() (Record, error)

	// ReadInto reads into an existing Record, reusing buffers.
	ReadInto(rec *Record) error

	// SetDeadline sets a deadline for blocking reads.
	// Zero time removes the deadline.
	SetDeadline(t time.Time)

	// Close releases resources and unblocks pending reads.
	Close() error

	// BufferSize returns the ring buffer size in bytes.
	BufferSize() int
}

// noopLink is a Link implementation that does nothing.
// It is returned by backends when an unsupported operation is silently ignored.
type noopLink struct{}

func (noopLink) Close() error            { return nil }
func (noopLink) FD() int                 { return -1 }
func (noopLink) Info() (*LinkInfo, error) { return &LinkInfo{}, nil }

// NoopLink is a Link that does nothing. It is returned when an unsupported
// operation is silently ignored (UnsupportedIgnore mode).
var NoopLink Link = noopLink{}

// Collection holds a set of related BPF maps and programs.
type Collection struct {
	// Maps contains all maps in the collection, keyed by name.
	Maps map[string]Map

	// Programs contains all programs in the collection, keyed by name.
	Programs map[string]Program
}

// Close releases all resources associated with the collection.
func (c *Collection) Close() error {
	var firstErr error

	for _, m := range c.Maps {
		if err := m.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	for _, p := range c.Programs {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// Backend provides an interface for loading and attaching BPF programs.
// Implementations can target either the kernel or userspace runtimes.
type Backend interface {
	// LoadCollection loads a collection of BPF maps and programs from the given spec.
	LoadCollection(spec *ebpf.CollectionSpec) (*Collection, error)

	// AttachUprobe attaches a program to a userspace probe.
	// symbol is the function name to attach to.
	// executable is the path to the binary or library.
	AttachUprobe(symbol string, executable string, prog Program, opts *UprobeOptions) (Link, error)

	// AttachUretprobe attaches a program to a userspace return probe.
	// symbol is the function name to attach to.
	// executable is the path to the binary or library.
	AttachUretprobe(symbol string, executable string, prog Program, opts *UprobeOptions) (Link, error)

	// AttachKprobe attaches a program to a kernel probe.
	// symbol is the kernel function name to attach to.
	AttachKprobe(symbol string, prog Program, opts *KprobeOptions) (Link, error)

	// AttachKretprobe attaches a program to a kernel return probe.
	// symbol is the kernel function name to attach to.
	AttachKretprobe(symbol string, prog Program, opts *KprobeOptions) (Link, error)

	// AttachTracepoint attaches a program to a kernel tracepoint.
	// group is the tracepoint group (e.g., "syscalls").
	// name is the tracepoint name (e.g., "sys_enter_openat").
	AttachTracepoint(group string, name string, prog Program) (Link, error)

	// AttachTracing attaches a program using fentry/fexit tracing.
	AttachTracing(prog Program, opts *TracingOptions) (Link, error)

	// AttachCgroup attaches a program to a cgroup.
	AttachCgroup(prog Program, opts *CgroupOptions) (Link, error)

	// NewRingBufReader creates a reader for a ring buffer map.
	NewRingBufReader(rb Map) (RingBufReader, error)

	// Close releases all resources associated with the backend.
	Close() error
}
