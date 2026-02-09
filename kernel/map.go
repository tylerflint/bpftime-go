package kernel

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/tylerflint/bpftime-go"
)

// kernelMap wraps an ebpf.Map to implement the bpftime.Map interface.
type kernelMap struct {
	m *ebpf.Map
}

// Lookup retrieves the value for a key from the map.
func (km *kernelMap) Lookup(key, valueOut interface{}) error {
	err := km.m.Lookup(key, valueOut)
	return mapError(err)
}

// Put is a convenience method that calls Update with BPF_ANY flags.
func (km *kernelMap) Put(key, value interface{}) error {
	return km.Update(key, value, bpftime.BPF_ANY)
}

// Update sets or updates a key-value pair in the map.
func (km *kernelMap) Update(key, value interface{}, flags bpftime.MapUpdateFlags) error {
	err := km.m.Update(key, value, toEbpfFlags(flags))
	return mapError(err)
}

// Delete removes a key from the map.
func (km *kernelMap) Delete(key interface{}) error {
	err := km.m.Delete(key)
	return mapError(err)
}

// Iterate returns an iterator over all entries in the map.
func (km *kernelMap) Iterate() *bpftime.MapIterator {
	return bpftime.NewMapIterator(km)
}

// NextKey returns the next key after the given key.
// If key is nil, returns the first key.
// Returns nil when there are no more keys.
func (km *kernelMap) NextKey(key interface{}) ([]byte, error) {
	nextKey, err := km.m.NextKeyBytes(key)
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, nil
		}
		return nil, mapError(err)
	}
	return nextKey, nil
}

// FD returns the file descriptor of the map.
func (km *kernelMap) FD() int {
	return km.m.FD()
}

// Info returns metadata about the map.
func (km *kernelMap) Info() (*bpftime.MapInfo, error) {
	info, err := km.m.Info()
	if err != nil {
		return nil, err
	}
	return &bpftime.MapInfo{
		Type:       info.Type,
		KeySize:    info.KeySize,
		ValueSize:  info.ValueSize,
		MaxEntries: info.MaxEntries,
		Flags:      info.Flags,
		Name:       info.Name,
	}, nil
}

// Close releases resources associated with the map.
func (km *kernelMap) Close() error {
	return km.m.Close()
}

// mapError converts cilium/ebpf errors to bpftime errors.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return bpftime.ErrNotFound
	}
	if errors.Is(err, ebpf.ErrKeyExist) {
		return bpftime.ErrKeyExist
	}
	return err
}

// toEbpfFlags converts bpftime.MapUpdateFlags to ebpf.MapUpdateFlags.
func toEbpfFlags(flags bpftime.MapUpdateFlags) ebpf.MapUpdateFlags {
	switch flags {
	case bpftime.BPF_NOEXIST:
		return ebpf.UpdateNoExist
	case bpftime.BPF_EXIST:
		return ebpf.UpdateExist
	default:
		return ebpf.UpdateAny
	}
}
