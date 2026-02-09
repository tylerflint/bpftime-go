package bpftime

import (
	"syscall"

	"github.com/cilium/ebpf"
	bpftimego "github.com/tylerflint/bpftime-go"
)

// bpftimeMap implements the bpftime.Map interface for the bpftime backend.
type bpftimeMap struct {
	fd        int
	name      string
	keySize   uint32
	valueSize uint32
	maxEnts   uint32
	mapType   ebpf.MapType
	flags     uint32
	closed    bool
}

// Lookup retrieves the value for a key from the map.
func (m *bpftimeMap) Lookup(key, valueOut interface{}) error {
	if m.closed {
		return syscall.EBADF
	}

	keyBytes, err := marshalKey(key, m.keySize)
	if err != nil {
		return err
	}

	valueBytes, err := cgoMapLookup(m.fd, keyBytes, m.valueSize)
	if err != nil {
		// Check if it's a "not found" error
		if cgoErr, ok := err.(*cgoErrorType); ok && cgoErr.code == -int(syscall.ENOENT) {
			return bpftimego.ErrNotFound
		}
		return err
	}

	return unmarshalValue(valueBytes, valueOut)
}

// Put is a convenience method that calls Update with BPF_ANY flags.
func (m *bpftimeMap) Put(key, value interface{}) error {
	return m.Update(key, value, bpftimego.BPF_ANY)
}

// Update sets or updates a key-value pair in the map.
func (m *bpftimeMap) Update(key, value interface{}, flags bpftimego.MapUpdateFlags) error {
	if m.closed {
		return syscall.EBADF
	}

	keyBytes, err := marshalKey(key, m.keySize)
	if err != nil {
		return err
	}

	valueBytes, err := marshalValue(value, m.valueSize)
	if err != nil {
		return err
	}

	err = cgoMapUpdate(m.fd, keyBytes, valueBytes, uint64(flags))
	if err != nil {
		if cgoErr, ok := err.(*cgoErrorType); ok {
			switch -cgoErr.code {
			case int(syscall.ENOENT):
				return bpftimego.ErrNotFound
			case int(syscall.EEXIST):
				return bpftimego.ErrKeyExist
			case int(syscall.E2BIG), int(syscall.ENOSPC):
				return bpftimego.ErrMapFull
			}
		}
		return err
	}

	return nil
}

// Delete removes a key from the map.
func (m *bpftimeMap) Delete(key interface{}) error {
	if m.closed {
		return syscall.EBADF
	}

	keyBytes, err := marshalKey(key, m.keySize)
	if err != nil {
		return err
	}

	err = cgoMapDelete(m.fd, keyBytes)
	if err != nil {
		if cgoErr, ok := err.(*cgoErrorType); ok && cgoErr.code == -int(syscall.ENOENT) {
			return bpftimego.ErrNotFound
		}
		return err
	}

	return nil
}

// Iterate returns an iterator over all entries in the map.
func (m *bpftimeMap) Iterate() *bpftimego.MapIterator {
	return bpftimego.NewMapIterator(m)
}

// NextKey returns the next key after the given key.
// If key is nil, returns the first key.
// Returns nil when there are no more keys.
func (m *bpftimeMap) NextKey(key interface{}) ([]byte, error) {
	if m.closed {
		return nil, syscall.EBADF
	}

	var keyBytes []byte
	var err error

	if key != nil {
		keyBytes, err = marshalKey(key, m.keySize)
		if err != nil {
			return nil, err
		}
	}

	nextKey, err := cgoMapGetNextKey(m.fd, keyBytes, m.keySize)
	if err != nil {
		// ENOENT means no more keys
		if cgoErr, ok := err.(*cgoErrorType); ok && cgoErr.code == -int(syscall.ENOENT) {
			return nil, nil
		}
		return nil, err
	}

	return nextKey, nil
}

// FD returns the file descriptor of the map.
func (m *bpftimeMap) FD() int {
	return m.fd
}

// Info returns metadata about the map.
func (m *bpftimeMap) Info() (*bpftimego.MapInfo, error) {
	if m.closed {
		return nil, syscall.EBADF
	}

	return &bpftimego.MapInfo{
		Type:       m.mapType,
		KeySize:    m.keySize,
		ValueSize:  m.valueSize,
		MaxEntries: m.maxEnts,
		Flags:      m.flags,
		Name:       m.name,
	}, nil
}

// Close releases resources associated with the map.
func (m *bpftimeMap) Close() error {
	if m.closed {
		return nil
	}

	m.closed = true
	cgoClose(m.fd)
	return nil
}

// Verify that bpftimeMap implements bpftime.Map.
var _ bpftimego.Map = (*bpftimeMap)(nil)
