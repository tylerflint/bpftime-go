// Package bpftime provides a userspace BPF backend using the bpftime runtime.
package bpftime

/*
#include "cgo_linux.h"
#include <stdlib.h>
#include <string.h>

// Wrapper for ringbuf callback that calls into Go
extern int goRingbufCallback(void* ctx, void* data, size_t len);

static int ringbuf_callback_wrapper(void* ctx, void* data, size_t len) {
    return goRingbufCallback(ctx, data, len);
}

static int call_ringbuf_poll(int fd, void* ctx) {
    return bpftime_cgo_ringbuf_poll(fd, ctx, ringbuf_callback_wrapper);
}
*/
import "C"

import (
	"unsafe"
)

// ShmMode specifies how shared memory should be handled.
type ShmMode int

const (
	// ShmRemoveAndCreate removes any existing shared memory and creates new.
	ShmRemoveAndCreate ShmMode = C.BPFTIME_SHM_REMOVE_AND_CREATE
	// ShmOpenOnly opens existing shared memory without creating.
	ShmOpenOnly ShmMode = C.BPFTIME_SHM_OPEN_ONLY
	// ShmNoCreate opens existing shared memory, fails if not present.
	ShmNoCreate ShmMode = C.BPFTIME_SHM_NO_CREATE
	// ShmCreateOrOpen creates shared memory if not present, otherwise opens existing.
	ShmCreateOrOpen ShmMode = C.BPFTIME_SHM_CREATE_OR_OPEN
)

// Initialize initializes the bpftime global shared memory.
func Initialize(mode ShmMode) error {
	result := C.bpftime_cgo_init(C.bpftime_cgo_shm_mode(mode))
	if result < 0 {
		return cgoError("bpftime_cgo_init", int(result))
	}
	return nil
}

// Destroy destroys the global shared memory data structure.
func Destroy() {
	C.bpftime_cgo_destroy()
}

// Remove removes the global shared memory from the system.
func Remove() {
	C.bpftime_cgo_remove()
}

// cgoMapCreate creates a new BPF map.
func cgoMapCreate(name string, mapType int, keySize, valueSize, maxEntries uint32, flags uint64) (int, error) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	attr := C.bpftime_cgo_map_attr{
		_type:      C.int(mapType),
		key_size:   C.uint32_t(keySize),
		value_size: C.uint32_t(valueSize),
		max_ents:   C.uint32_t(maxEntries),
		flags:      C.uint64_t(flags),
	}

	fd := C.bpftime_cgo_map_create(cName, &attr)
	if fd < 0 {
		return -1, cgoError("bpftime_cgo_map_create", int(fd))
	}
	return int(fd), nil
}

// cgoMapLookup looks up a value in a map.
func cgoMapLookup(fd int, key []byte, valueSize uint32) ([]byte, error) {
	value := make([]byte, valueSize)

	var keyPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}

	result := C.bpftime_cgo_map_lookup(
		C.int(fd),
		keyPtr,
		unsafe.Pointer(&value[0]),
		C.uint32_t(valueSize),
	)
	if result < 0 {
		return nil, cgoError("bpftime_cgo_map_lookup", int(result))
	}
	return value, nil
}

// cgoMapUpdate updates a value in a map.
func cgoMapUpdate(fd int, key, value []byte, flags uint64) error {
	var keyPtr, valuePtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}
	if len(value) > 0 {
		valuePtr = unsafe.Pointer(&value[0])
	}

	result := C.bpftime_cgo_map_update(
		C.int(fd),
		keyPtr,
		valuePtr,
		C.uint64_t(flags),
	)
	if result < 0 {
		return cgoError("bpftime_cgo_map_update", int(result))
	}
	return nil
}

// cgoMapDelete deletes a key from a map.
func cgoMapDelete(fd int, key []byte) error {
	var keyPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}

	result := C.bpftime_cgo_map_delete(C.int(fd), keyPtr)
	if result < 0 {
		return cgoError("bpftime_cgo_map_delete", int(result))
	}
	return nil
}

// cgoMapGetNextKey gets the next key in a map.
func cgoMapGetNextKey(fd int, key []byte, keySize uint32) ([]byte, error) {
	nextKey := make([]byte, keySize)

	var keyPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}

	result := C.bpftime_cgo_map_get_next_key(
		C.int(fd),
		keyPtr,
		unsafe.Pointer(&nextKey[0]),
	)
	if result < 0 {
		return nil, cgoError("bpftime_cgo_map_get_next_key", int(result))
	}
	return nextKey, nil
}

// cgoMapInfo holds information about a map.
type cgoMapInfo struct {
	Type       int
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint64
	Name       string
}

// cgoMapGetInfo gets information about a map.
func cgoMapGetInfo(fd int) (*cgoMapInfo, error) {
	var info C.bpftime_cgo_map_info

	result := C.bpftime_cgo_map_get_info(C.int(fd), &info)
	if result < 0 {
		return nil, cgoError("bpftime_cgo_map_get_info", int(result))
	}

	return &cgoMapInfo{
		Type:       int(info._type),
		KeySize:    uint32(info.key_size),
		ValueSize:  uint32(info.value_size),
		MaxEntries: uint32(info.max_ents),
		Flags:      uint64(info.flags),
		Name:       C.GoString(&info.name[0]),
	}, nil
}

// cgoIsRingbuf checks if a fd is a ring buffer map.
func cgoIsRingbuf(fd int) bool {
	return C.bpftime_cgo_is_ringbuf(C.int(fd)) != 0
}

// cgoIsMapFD checks if a fd is a map.
func cgoIsMapFD(fd int) bool {
	return C.bpftime_cgo_is_map_fd(C.int(fd)) != 0
}

// cgoProgLoad loads a BPF program.
func cgoProgLoad(name string, insns []byte, progType int) (int, error) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	// Instructions are 8 bytes each (struct ebpf_inst)
	insnCount := len(insns) / 8
	if insnCount == 0 {
		return -1, cgoError("bpftime_cgo_prog_load: no instructions", -1)
	}

	fd := C.bpftime_cgo_prog_load(
		cName,
		(*C.bpftime_cgo_ebpf_inst)(unsafe.Pointer(&insns[0])),
		C.size_t(insnCount),
		C.int(progType),
	)
	if fd < 0 {
		return -1, cgoError("bpftime_cgo_prog_load", int(fd))
	}
	return int(fd), nil
}

// cgoIsProgFD checks if a fd is a program.
func cgoIsProgFD(fd int) bool {
	return C.bpftime_cgo_is_prog_fd(C.int(fd)) != 0
}

// cgoUprobeCreate creates a uprobe perf event.
func cgoUprobeCreate(pid int, path string, offset uint64, retprobe bool, refCtrOff uint64) (int, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	retprobeInt := 0
	if retprobe {
		retprobeInt = 1
	}

	fd := C.bpftime_cgo_uprobe_create(
		C.int(pid),
		cPath,
		C.uint64_t(offset),
		C.int(retprobeInt),
		C.size_t(refCtrOff),
	)
	if fd < 0 {
		return -1, cgoError("bpftime_cgo_uprobe_create", int(fd))
	}
	return int(fd), nil
}

// cgoKprobeCreate creates a kprobe perf event.
func cgoKprobeCreate(funcName string, addr uint64, retprobe bool, refCtrOff uint64) (int, error) {
	cFuncName := C.CString(funcName)
	defer C.free(unsafe.Pointer(cFuncName))

	retprobeInt := 0
	if retprobe {
		retprobeInt = 1
	}

	fd := C.bpftime_cgo_kprobe_create(
		cFuncName,
		C.uint64_t(addr),
		C.int(retprobeInt),
		C.size_t(refCtrOff),
	)
	if fd < 0 {
		return -1, cgoError("bpftime_cgo_kprobe_create", int(fd))
	}
	return int(fd), nil
}

// cgoTracepointCreate creates a tracepoint perf event.
func cgoTracepointCreate(pid int, tpID int32) (int, error) {
	fd := C.bpftime_cgo_tracepoint_create(C.int(pid), C.int32_t(tpID))
	if fd < 0 {
		return -1, cgoError("bpftime_cgo_tracepoint_create", int(fd))
	}
	return int(fd), nil
}

// cgoAttachPerfToBpf attaches a perf event to a BPF program.
func cgoAttachPerfToBpf(perfFD, bpfFD int) error {
	result := C.bpftime_cgo_attach_perf_to_bpf(C.int(perfFD), C.int(bpfFD))
	if result < 0 {
		return cgoError("bpftime_cgo_attach_perf_to_bpf", int(result))
	}
	return nil
}

// cgoAttachPerfToBpfWithCookie attaches a perf event to a BPF program with a cookie.
func cgoAttachPerfToBpfWithCookie(perfFD, bpfFD int, cookie uint64) error {
	result := C.bpftime_cgo_attach_perf_to_bpf_with_cookie(C.int(perfFD), C.int(bpfFD), C.uint64_t(cookie))
	if result < 0 {
		return cgoError("bpftime_cgo_attach_perf_to_bpf_with_cookie", int(result))
	}
	return nil
}

// cgoPerfEnable enables a perf event.
func cgoPerfEnable(fd int) error {
	result := C.bpftime_cgo_perf_enable(C.int(fd))
	if result < 0 {
		return cgoError("bpftime_cgo_perf_enable", int(result))
	}
	return nil
}

// cgoPerfDisable disables a perf event.
func cgoPerfDisable(fd int) error {
	result := C.bpftime_cgo_perf_disable(C.int(fd))
	if result < 0 {
		return cgoError("bpftime_cgo_perf_disable", int(result))
	}
	return nil
}

// cgoIsPerfEventFD checks if a fd is a perf event.
func cgoIsPerfEventFD(fd int) bool {
	return C.bpftime_cgo_is_perf_event_fd(C.int(fd)) != 0
}

// cgoRingbufPoll polls a ring buffer for data.
func cgoRingbufPoll(fd int, ctx uintptr) (int, error) {
	result := C.call_ringbuf_poll(C.int(fd), unsafe.Pointer(ctx))
	if result < 0 {
		return 0, cgoError("bpftime_cgo_ringbuf_poll", int(result))
	}
	return int(result), nil
}

// cgoClose closes a bpftime fd.
func cgoClose(fd int) {
	C.bpftime_cgo_close(C.int(fd))
}

// cgoError creates an error from a CGO result code.
func cgoError(fn string, code int) error {
	return &cgoErrorType{fn: fn, code: code}
}

type cgoErrorType struct {
	fn   string
	code int
}

func (e *cgoErrorType) Error() string {
	return e.fn + " failed with code " + itoa(e.code)
}

// Simple int to string conversion to avoid importing strconv
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
