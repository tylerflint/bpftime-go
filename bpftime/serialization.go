package bpftime

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
)

// marshalKey converts a key interface{} to raw bytes for map operations.
func marshalKey(key interface{}, expectedSize uint32) ([]byte, error) {
	return marshalValue(key, expectedSize)
}

// marshalValue converts a value interface{} to raw bytes for map operations.
func marshalValue(value interface{}, expectedSize uint32) ([]byte, error) {
	if value == nil {
		return make([]byte, expectedSize), nil
	}

	// Handle []byte directly
	if b, ok := value.([]byte); ok {
		if uint32(len(b)) != expectedSize {
			return nil, fmt.Errorf("byte slice length %d does not match expected size %d", len(b), expectedSize)
		}
		return b, nil
	}

	// Handle pointer to byte slice
	if bp, ok := value.(*[]byte); ok {
		if bp == nil {
			return make([]byte, expectedSize), nil
		}
		if uint32(len(*bp)) != expectedSize {
			return nil, fmt.Errorf("byte slice length %d does not match expected size %d", len(*bp), expectedSize)
		}
		return *bp, nil
	}

	// Use binary.Write for structs and primitives
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, value); err != nil {
		return nil, fmt.Errorf("failed to marshal value: %w", err)
	}

	result := buf.Bytes()
	if uint32(len(result)) != expectedSize {
		return nil, fmt.Errorf("marshaled value size %d does not match expected size %d", len(result), expectedSize)
	}

	return result, nil
}

// unmarshalValue reads raw bytes into a value interface{}.
func unmarshalValue(data []byte, valueOut interface{}) error {
	if valueOut == nil {
		return nil
	}

	// Handle *[]byte directly - just copy the data
	if bp, ok := valueOut.(*[]byte); ok {
		*bp = make([]byte, len(data))
		copy(*bp, data)
		return nil
	}

	// Use binary.Read for structs and primitives
	return binary.Read(bytes.NewReader(data), binary.LittleEndian, valueOut)
}

// sizeOf returns the binary size of a value.
func sizeOf(v interface{}) (uint32, error) {
	if v == nil {
		return 0, fmt.Errorf("cannot determine size of nil")
	}

	// Handle []byte directly
	if b, ok := v.([]byte); ok {
		return uint32(len(b)), nil
	}

	// Handle *[]byte
	if bp, ok := v.(*[]byte); ok {
		if bp == nil {
			return 0, fmt.Errorf("cannot determine size of nil pointer")
		}
		return uint32(len(*bp)), nil
	}

	// Use reflect to determine size
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}

	size := int(t.Size())
	if size == 0 {
		return 0, fmt.Errorf("cannot determine size of type %T", v)
	}

	return uint32(size), nil
}
